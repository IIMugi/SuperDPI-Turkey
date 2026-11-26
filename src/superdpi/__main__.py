"""SuperDPI Hybrid uygulama giriş noktası (CLI & Masaüstü GUI)."""

from __future__ import annotations

import argparse
import sys

from superdpi.gui import SuperDPIApp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SuperDPI Hybrid — Superonline DPI & DoH Çözücü")
    parser.add_argument("--minimized", action="store_true", help="Sistem tepsisinde küçültülmüş başlat")
    parser.add_argument("--autostart-connect", action="store_true", help="Açılışta son seçili profili otomatik başlat")
    parser.add_argument("--self-test", action="store_true", help="Arayüzü başlatıp 1 sn sonra doğrulama için kapat")
    args = parser.parse_args(argv)

    app = SuperDPIApp(
        start_minimized=args.minimized,
        autostart_connect=args.autostart_connect,
    )
    if args.self_test:
        app.after(900, app._quit_completely)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
