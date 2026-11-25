"""Atheris harness: uvicorn's C HTTP parser (httptools -> llhttp).

This is the DEFAULT, 0-auth request-parsing path of a uvicorn/FastAPI deployment: raw bytes
off the socket are fed straight into httptools before any application/auth code runs. A parser
crash here is a pre-auth memory-safety / logic bug on the real attack surface.

Run:  python tests/fuzz/fuzz_httptools.py -atheris_runs=200000 tests/fuzz/corpus_httptools
"""
import sys
import atheris

with atheris.instrument_imports():
    import httptools


class _Collector:
    # minimal callback sink; callbacks must not raise on valid parses
    def on_message_begin(self): pass
    def on_url(self, url): pass
    def on_header(self, name, value): pass
    def on_headers_complete(self): pass
    def on_body(self, body): pass
    def on_message_complete(self): pass
    def on_chunk_header(self): pass
    def on_chunk_complete(self): pass
    def on_status(self, status): pass


def TestOneInput(data):
    parser = httptools.HttpRequestParser(_Collector())
    try:
        parser.feed_data(data)
    except httptools.HttpParserError:
        # malformed request -> expected, not a bug
        return
    except httptools.HttpParserUpgrade:
        return
    except UnicodeDecodeError:
        return


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
