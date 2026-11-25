"""Atheris harness: python-multipart streaming form parser.

python-multipart parses multipart/form-data bodies on the DEFAULT request path (FastAPI/
Starlette `Form(...)`/`UploadFile`, Flask-style forms). It has a hand-written byte state
machine - a classic place for pre-auth parsing bugs (CVE-2024-53981 was a DoS here). We feed
attacker-controlled body bytes under a fuzzer-chosen boundary.

Run:  python tests/fuzz/fuzz_multipart.py -atheris_runs=300000 tests/fuzz/corpus_multipart
"""
import sys
import atheris

with atheris.instrument_imports():
    from multipart.multipart import MultipartParser


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    blen = fdp.ConsumeIntInRange(1, 20)
    boundary = fdp.ConsumeBytes(blen) or b"x"
    body = fdp.ConsumeBytes(fdp.remaining_bytes())
    parser = MultipartParser(boundary)
    try:
        parser.write(body)
        parser.finalize()
    except (ValueError, AssertionError):
        # parser's own documented error signalling -> expected, not a crash
        return


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
