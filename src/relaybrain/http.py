"""HTTP and MCP adapters share source channel authentication and Guardian."""
import json
import queue
import threading
from jsonschema.exceptions import ValidationError
from contextlib import asynccontextmanager
from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route,Mount
from starlette.concurrency import run_in_threadpool
from .control import Denied,AuditUnavailable
from .service import Unavailable
from .foundation.postgres.native import ByteReadGateExceeded
from . import notes_door,stats_door

class ChannelMiddleware:
    def __init__(self,app,guardian,governor=None):self.app,self.guardian,self.governor=app,guardian,governor
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":return await self.app(scope,receive,send)
        headers=dict(scope.get("headers",[]))
        try:self.guardian.channel(headers.get(b"authorization",b""))
        except Denied:return await JSONResponse({"error":"refused"},status_code=401)(scope,receive,send)
        if scope.get("method")=="POST":
            is_write=self.governor is not None and scope.get("path","").startswith("/knowledge/write/")
            limit=1048576 if is_write else 65536
            body=bytearray()
            while True:
                message=await receive()
                if message["type"]!="http.request":break
                body.extend(message.get("body",b""))
                if len(body)>limit:
                    if is_write:return await JSONResponse({"protocol_version":1,"status":"refused","code":"content_invalid"},status_code=413)(scope,receive,send)
                    try:self.guardian.audit("request","deny","invalid_request")
                    except AuditUnavailable:return await JSONResponse({"error":"unavailable"},status_code=503)(scope,receive,send)
                    return await JSONResponse({"error":"invalid_request"},status_code=413)(scope,receive,send)
                if not message.get("more_body"):break
            original=receive;sent=False
            async def bounded_receive():
                nonlocal sent
                if not sent:
                    sent=True;return {"type":"http.request","body":bytes(body),"more_body":False}
                return await original()
            receive=bounded_receive
        return await self.app(scope,receive,send)

def application(service,governor=None):
    mcp=FastMCP("RelayBrain read source")
    @mcp.tool
    def source_search(request:dict)->dict:
        return service.search(request)
    @mcp.tool
    def source_get(request:dict)->dict:
        try:
            return service.get(request)
        except ByteReadGateExceeded:
            raise Unavailable() from None
    @mcp.tool
    def source_explain(request:dict)->dict:
        return service.explain(request)
    mcp_app=mcp.http_app(path="/")
    # Vault notes door (knowledge views design v5, slice V1): only a kf driver configured with `notes: true` serves it.
    notes_driver=next((d for d in service.drivers if getattr(d,"notes",None) is not None),None)
    async def notes(request):
        body=bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body)>65536:return JSONResponse({"error":"invalid_request"},413)
        try:
            r=json.loads(body)
        except (ValueError,TypeError):
            r=None
        try:
            status,result=await run_in_threadpool(notes_door.handle,service,notes_driver,request.url.path.rsplit("/",1)[1],r)
        except AuditUnavailable:
            return JSONResponse({"error":"unavailable"},503)
        return JSONResponse(result,status)
    async def stats(request):
        body=bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body)>65536:return JSONResponse({"error":"invalid_request"},413)
        try:
            r=json.loads(body)
        except (ValueError,TypeError):
            r=None
        try:
            status,result=await run_in_threadpool(stats_door.handle,service,governor,r)
        except AuditUnavailable:
            return JSONResponse({"error":"unavailable"},503)
        return JSONResponse(result,status)
    async def native(request):
        body=bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body)>65536:return JSONResponse({"error":"invalid_request"},413)
        try:
            try:
                r=json.loads(body)
                if not isinstance(r,dict):raise ValueError()
            except (ValueError,TypeError):
                service.guardian.audit("request","deny","invalid_request")
                raise
            result=await run_in_threadpool(service.get if request.url.path.endswith("/get") else service.search,r)
            return JSONResponse(result)
        except Denied:return JSONResponse({"error":"refused"},403)
        except (ValueError,TypeError,KeyError,ValidationError):return JSONResponse({"error":"invalid_request"},400)
        except ByteReadGateExceeded:return JSONResponse({"error":"unavailable"},429)
        except (Unavailable,AuditUnavailable):return JSONResponse({"error":"unavailable"},503)
    @asynccontextmanager
    async def lifespan(app):
        async with mcp_app.lifespan(app):
            refresh = getattr(service, "lifecycle_refresh", None)
            if refresh is not None:refresh.start()
            if notes_driver is not None:notes_driver.index_keeper.start()
            if governor is not None and hasattr(governor, "start_janitor"):
                governor.start_janitor()
            try:yield
            finally:
                if governor is not None and hasattr(governor, "stop_janitor"):
                    governor.stop_janitor()
                if refresh is not None:refresh.stop()
                if notes_driver is not None:notes_driver.index_keeper.stop()
    async def health(request):
        refresh = getattr(service, "lifecycle_refresh", None)
        result = refresh.health() if refresh is not None else {"ready": True}
        return JSONResponse(result, status_code=200 if result["ready"] else 503)
    routes=[Route("/healthz",health,methods=["GET"]),Route("/knowledge/search",native,methods=["POST"]),Route("/knowledge/get",native,methods=["POST"]),Route("/knowledge/stats",stats,methods=["POST"])]
    if notes_driver is not None:
        routes+=[Route("/knowledge/notes/"+op,notes,methods=["POST"]) for op in notes_door.OPS]
    if governor is not None:
        # RB-11 Governor v0 (C.2) + E499(2) (256 KiB note body limit, 1 MiB request cap): three POST-only write
        # verbs beside the read pair, under the same channel middleware. Refusals carry {"protocol_version":1,"status":"refused","code"}.
        async def write(request):
            body=bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body)>1048576:return JSONResponse({"protocol_version":1,"status":"refused","code":"content_invalid"},413)
            try:
                r=json.loads(body)
            except (ValueError,TypeError):
                r=None
            status,result=await run_in_threadpool(governor.handle,request.url.path.rsplit("/",1)[1],r)
            return JSONResponse(result,status)

        async def _stream_propose(request, propose_fn):
            assertion=request.headers.get("x-rh-write-assertion","")
            meta_hdr=request.headers.get("x-rh-document-meta","")
            content_type=request.headers.get("content-type","")
            q=queue.Queue(maxsize=4)
            done_evt=threading.Event()
            def sync_stream():
                while True:
                    item=q.get()
                    if item is None:break
                    if isinstance(item,BaseException):raise item
                    yield item
            res_box=[]
            def run_worker():
                try:
                    res_box.append(propose_fn(
                        assertion=assertion,
                        meta_header=meta_hdr,
                        content_type=content_type,
                        stream=sync_stream(),
                    ))
                except BaseException as exc:
                    res_box.append(exc)
                finally:
                    done_evt.set()
            t=threading.Thread(target=run_worker,daemon=True)
            t.start()
            try:
                async for chunk in request.stream():
                    if done_evt.is_set():break
                    while not done_evt.is_set():
                        try:
                            q.put(bytes(chunk),timeout=0.02)
                            break
                        except queue.Full:
                            continue
                while not done_evt.is_set():
                    try:
                        q.put(None,timeout=0.02)
                        break
                    except queue.Full:
                        continue
            except BaseException as exc:
                while not done_evt.is_set():
                    try:
                        q.put(exc,timeout=0.02)
                        break
                    except queue.Full:
                        continue
            await run_in_threadpool(t.join)
            if not res_box or isinstance(res_box[0],BaseException):
                return JSONResponse({"protocol_version":1,"status":"refused","code":"internal_error"},500)
            status,result=res_box[0]
            return JSONResponse(result,status)

        async def write_document_propose(request):
            return await _stream_propose(request, governor.propose_document_stream)

        async def write_media_propose(request):
            return await _stream_propose(request, governor.propose_media_stream)

        async def document_status(request):
            body=bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body)>65536:return JSONResponse({"error":"invalid_request"},413)
            try:
                r=json.loads(body)
            except (ValueError,TypeError):
                r=None
            status,result=await run_in_threadpool(governor.document_status,r)
            return JSONResponse(result,status)

        routes+=[Route("/knowledge/write/"+verb,write,methods=["POST"]) for verb in ("propose","preview","commit")]
        routes.append(Route("/knowledge/write/document/propose",write_document_propose,methods=["PUT"]))
        routes.append(Route("/knowledge/write/media/propose",write_media_propose,methods=["PUT"]))
        routes.append(Route("/knowledge/document/status",document_status,methods=["POST"]))

        async def documents_resolve(request):
            body=bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body)>65536:return JSONResponse({"error":"invalid_request"},413)
            try:
                r=json.loads(body)
            except (ValueError,TypeError):
                r=None
            status,result=await run_in_threadpool(governor.documents_resolve,r)
            return JSONResponse(result,status)

        routes.append(Route("/knowledge/documents/resolve",documents_resolve,methods=["POST"]))
    app=Starlette(routes=routes+[Mount("/mcp",mcp_app)],lifespan=lifespan)
    return ChannelMiddleware(app,service.guardian,governor)
