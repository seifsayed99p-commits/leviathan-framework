from __future__ import annotations
import argparse, asyncio, json, logging, re, sys
from pathlib import Path
from .harvester   import Config, Harvester, HttpxTransport, ShutdownIncomplete
from .models      import InvalidRecord, Product, identifier
from .writer      import PersistenceWriter, WriterError
from .adaptive    import AdaptiveSemaphore
from .location    import area_for, AREA_A
from .signer      import RequestSigner, NullSigner, SigningKey


class RedactingFilter(logging.Filter):
    _pat = re.compile(
        r"(?i)\b(authorization|cookie|token|signature|api[_-]?key|signing[_-]?key)\b"
        r"(\"?\s*[:=]\s*)([^\s,;\"']+)"
    )
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg  = self._pat.sub(r"\1\2***", record.getMessage())
        record.args = ()
        return True


def _build_signer(args, frida_bridge) -> RequestSigner | NullSigner:
    # Priority: explicit key flag > Frida extraction > NullSigner
    if getattr(args, "signing_key", None):
        try:
            key = SigningKey.from_hex(args.signing_key)
            return RequestSigner(key)
        except Exception as exc:
            logging.error("signing_key_invalid reason=%s", exc)
            return NullSigner()
    if frida_bridge is not None:
        from .signer import signer_from_frida
        return signer_from_frida(frida_bridge)
    return NullSigner()


def _build_transport_factory(args, frida_bridge, shared_sem, signer, area):
    if args.use_cffi:
        from .transport_cffi import CffiTransport
        cfg = Config(
            base_url        = args.base_url,
            path_template   = args.path_template,
            items_path      = tuple(args.items_path.split(".")),
            max_concurrency = args.concurrency,
            headers         = dict(h.split(":", 1) for h in (args.headers or [])),
        )
        def cffi_factory():
            return CffiTransport(
                cfg,
                frida     = frida_bridge,
                semaphore = shared_sem,
                signer    = signer,
                area      = area,
            )
        return cffi_factory
    else:
        cfg = Config(
            base_url        = args.base_url,
            path_template   = args.path_template,
            items_path      = tuple(args.items_path.split(".")),
            max_concurrency = args.concurrency,
            headers         = dict(h.split(":", 1) for h in (args.headers or [])),
        )
        return lambda: HttpxTransport(cfg)


def generate_ai_report(report, db_path: Path, out_path: Path, *,
                       signer_name: str = "") -> Path:
    """Leviathan AI: anomalies + findings + Markdown report for a run.

    Reads the committed products back from the run's SQLite database,
    runs the statistical detectors and the insights engine, and writes
    a professional assessment report to ``out_path``. The LLM narrative
    activates only when LEVIATHAN_LLM_API_KEY is set (see
    forge.ai.report.llm_from_env); otherwise the report uses the
    deterministic offline summary.
    """
    import sqlite3
    from .ai.anomaly  import detect_price_outliers
    from .ai.insights import analyze_run
    from .ai.report   import build_report, llm_from_env

    products: list[Product] = []
    try:
        conn = sqlite3.connect(db_path)
        try:
            rows = conn.execute(
                "SELECT store_id, product_id, name, price_cents FROM products"
            ).fetchall()
        finally:
            conn.close()
        products = [Product(*row) for row in rows]
    except Exception:
        products = []

    anomalies = detect_price_outliers(products)
    signals = {"run_signer": signer_name} if signer_name else {}
    findings = analyze_run(report, products=products,
                           anomalies=anomalies, signals=signals)
    text = build_report(run_report=report, findings=findings,
                        anomalies=anomalies, llm=llm_from_env())
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    return out_path


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger().addFilter(RedactingFilter())

    p = argparse.ArgumentParser(prog="leviathan")
    p.add_argument("--base-url",      required=True)
    p.add_argument("--stores",        required=True,
                   help="comma-separated store IDs")
    p.add_argument("--out",           type=Path, default=Path("./forge_out"))
    p.add_argument("--concurrency",   type=int,  default=4)
    p.add_argument("--items-path",    default="data.food_list")
    p.add_argument("--path-template", default="/stores/{store_id}/products")
    p.add_argument("--header",        dest="headers", action="append",
                   metavar="Name:Value")
    # transport
    p.add_argument("--use-cffi",      action="store_true",
                   help="TLS fingerprint spoofing via curl_cffi")
    # signing
    p.add_argument("--signing-key",   default=None,
                   metavar="HEX",
                   help="HMAC-SHA256 key hex (from Frida extraction). "
                        "If omitted and --use-cffi, extracted from live app via Frida.")
    # geo
    p.add_argument("--area",          default="area_a",
                   help="example delivery area: area_a, area_b, area_c, area_d (default: area_a)")
    # frida
    p.add_argument("--frida-package", default="com.example.app")
    p.add_argument("--frida-script",  type=Path, default=None)
    p.add_argument("--no-frida",      action="store_true")
    # ai edition
    p.add_argument("--ai-report",     type=Path, default=None,
                   metavar="PATH",
                   help="after the run, write a Leviathan AI assessment "
                        "report (anomaly detection + severity-ranked "
                        "findings) to PATH")
    args = p.parse_args(argv)

    try:
        config = Config(
            base_url        = args.base_url,
            path_template   = args.path_template,
            items_path      = tuple(args.items_path.split(".")),
            max_concurrency = args.concurrency,
        )
        stores = [identifier(s.strip(), "store_id") for s in args.stores.split(",")]
        area   = area_for(args.area)
    except (ValueError, InvalidRecord) as exc:
        logging.error("config_invalid reason=%s", exc)
        return 1

    # ── Frida ──────────────────────────────────────────────────────────────
    frida_bridge = None
    if args.use_cffi and not args.no_frida and not args.signing_key:
        from .frida_bridge import FridaBridge
        script_path  = args.frida_script or (Path(__file__).parent / "frida_hooks.js")
        frida_bridge = FridaBridge(package=args.frida_package, script_path=script_path)
        try:
            frida_bridge.attach()
            logging.info("frida_ready")
        except Exception as exc:
            logging.warning("frida_attach_failed reason=%s — continuing without", exc)
            frida_bridge = None

    signer     = _build_signer(args, frida_bridge)
    shared_sem = (
        AdaptiveSemaphore(ceiling=args.concurrency, floor=1, recovery_seconds=60.0)
        if args.use_cffi else None
    )

    logging.info(
        "run_config stores=%d area=%s signer=%s",
        len(stores), area.city, type(signer).__name__,
    )

    # ── run ────────────────────────────────────────────────────────────────
    args.out.mkdir(parents=True, exist_ok=True)
    writer    = PersistenceWriter(args.out / "products.db")
    transport = _build_transport_factory(args, frida_bridge, shared_sem, signer, area)
    harvester = Harvester(writer, transport, config)

    try:
        report = asyncio.run(harvester.run(stores))
    except ShutdownIncomplete as exc:
        logging.error("shutdown_incomplete reason=%s", exc)
        return 3
    except (WriterError, KeyboardInterrupt) as exc:
        logging.error("run_aborted reason=%s", type(exc).__name__)
        return 130 if isinstance(exc, KeyboardInterrupt) else 2
    except Exception as exc:
        logging.error("run_failed reason=%s", type(exc).__name__)
        return 2
    finally:
        if frida_bridge is not None:
            frida_bridge.detach()

    # ── Leviathan AI report (opt-in via --ai-report) ───────────────────
    if args.ai_report is not None:
        try:
            written = generate_ai_report(
                report, args.out / "products.db", args.ai_report,
                signer_name=type(signer).__name__,
            )
            logging.info("ai_report_written path=%s", written)
        except Exception as exc:
            logging.warning("ai_report_failed reason=%s", type(exc).__name__)

    print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    return 0 if report.verification == "VERIFIED" else 2


if __name__ == "__main__":
    sys.exit(main())
