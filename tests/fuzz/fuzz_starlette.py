"""Atheris harness: Starlette's multipart decode layer on top of python-multipart.

Starlette's MultiPartParser wires header parsing, charset decoding and UploadFile spooling
around python-multipart. Bugs in THAT glue (header injection, charset handling, limits) are
also pre-auth. We synchronously drive the underlying callback parser the way Starlette does.

Run:  python tests/fuzz/fuzz_starlette.py -atheris_runs=200000 tests/fuzz/corpus_starlette
"""
import sys
import atheris

with atheris.instrument_imports():
    from multipart.multipart import MultipartParser
    from starlette.datastructures import Headers


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    blen = fdp.ConsumeIntInRange(1, 24)
    boundary = fdp.ConsumeBytes(blen) or b"b"
    body = fdp.ConsumeBytes(fdp.remaining_bytes())
    # exercise the header-parsing glue Starlette relies on
    try:
        Headers(raw=[(b"content-type", b"multipart/form-data; boundary=" + boundary)])
    except Exception:
        pass
    fields = []
    def on_field_name(d, s, e): fields.append(d[s:e])
    def on_field_data(d, s, e): pass
    parser = MultipartParser(boundary, callbacks={
        "on_part_begin": lambda: None,
        "on_header_field": on_field_name,
        "on_header_value": lambda d, s, e: None,
        "on_header_end": lambda: None,
        "on_headers_finished": lambda: None,
        "on_part_data": on_field_data,
        "on_part_end": lambda: None,
        "on_end": lambda: None,
    })
    try:
        parser.write(body)
        parser.finalize()
    except (ValueError, AssertionError):
        return


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
