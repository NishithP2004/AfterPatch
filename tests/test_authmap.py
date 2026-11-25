"""Unit test for the wrapper-aware auth-boundary mapper on a synthetic FastAPI app."""
import os, tempfile, textwrap
from afterpatch.authmap import map_routes

APP = textwrap.dedent('''
    from fastapi import APIRouter, Depends
    from typing import Annotated
    router = APIRouter()

    async def user_api_key_auth(req): ...
    async def archive_writer(caller: Annotated[dict, Depends(user_api_key_auth)]): return caller
    async def write_admin(u: Annotated[dict, Depends(user_api_key_auth)]): return u

    @router.get("/health")
    async def health(): return {"ok": True}

    @router.post("/upload")
    async def upload(caller: Annotated[dict, Depends(archive_writer)]): return {}

    @router.post("/admin/wipe")
    async def wipe(u: Annotated[dict, Depends(write_admin)]): return {}

    @router.post("/chat")
    async def chat(u: dict = Depends(user_api_key_auth)): return {}
''')


def test_wrapper_resolution():
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "app.py"), "w").write(APP)
        verdicts, meta = map_routes(d)
        by_path = {v.path: v for v in verdicts}
        assert by_path["/health"].pre_auth is True
        # wrappers that Depend on auth must be resolved as authenticated:
        assert by_path["/upload"].pre_auth is False
        assert by_path["/admin/wipe"].pre_auth is False
        assert by_path["/chat"].pre_auth is False
        assert "archive_writer" in meta["auth_enforcing_functions"]
        assert "write_admin" in meta["auth_enforcing_functions"]
        print("OK: wrapper-aware auth resolution correct")


if __name__ == "__main__":
    test_wrapper_resolution()
