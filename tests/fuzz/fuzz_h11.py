"""Atheris harness: h11 pure-Python HTTP/1.1 state machine (uvicorn's --http h11 path).

h11 is the other default server-side HTTP parser uvicorn can use. We drive the SERVER side
with attacker bytes exactly as it sees them pre-auth.

Run:  python tests/fuzz/fuzz_h11.py -atheris_runs=200000 tests/fuzz/corpus_h11
"""
import sys
import atheris

with atheris.instrument_imports():
    import h11


def TestOneInput(data):
    conn = h11.Connection(h11.SERVER)
    try:
        conn.receive_data(data)
        while True:
            event = conn.next_event()
            if event in (h11.NEED_DATA, h11.PAUSED):
                break
            if isinstance(event, h11.ConnectionClosed):
                break
    except h11.RemoteProtocolError:
        return      # malformed peer data -> expected
    except (h11.LocalProtocolError, StopIteration):
        return


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
