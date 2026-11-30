"""Bounded local codec for the browser phase; stdin/stdout only, no case or product access."""
import importlib.util
from pathlib import Path
import sys


def main():
    spec = importlib.util.spec_from_file_location('office', Path(__file__).with_name('onlyoffice-browser.py'))
    office = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(office)
    if sys.argv[1:] == ['seed'] and not sys.stdin.buffer.read(1):
        sys.stdout.buffer.write(office.source_docx())
    elif sys.argv[1:] == ['paragraphs']:
        data = sys.stdin.buffer.read(1048577)
        if len(data) > 1048576:
            raise ValueError()
        text = office.docx_text(data)
        if len(text) > 512 or not text.isascii():
            raise ValueError()
        sys.stdout.write(text)
    else:
        raise ValueError()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('Office fixture codec refused') from None
