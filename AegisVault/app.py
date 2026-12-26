"""AegisVault FastAPI application entry point."""
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse

from core.assessment import router as assessment_router

MAX_REQUEST_BYTES = 2_000_000

app = FastAPI(
    title="AegisVault",
    description="Offline credential-security assessment for authorised lab data.",
    version="1.1.0",
)
app.include_router(assessment_router)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(request: Request, exc: RequestValidationError):
    """Never echo submitted credential records or candidate plaintext in errors."""
    safe_errors = [
        {
            "location": list(error.get("loc", ())),
            "message": error.get("msg", "Invalid input."),
            "type": error.get("type", "value_error"),
        }
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": safe_errors})


@app.middleware("http")
async def request_limits_and_security_headers(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            request_size = int(content_length)
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})
        if request_size < 0 or request_size > MAX_REQUEST_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request body exceeds the 2 MB limit."})

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health")
def health():
    return {"status": "online", "product": "AegisVault", "version": app.version}


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(Path(__file__).parent / "index.html")
