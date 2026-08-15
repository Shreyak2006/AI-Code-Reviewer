from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.analyzer import analyze_code


app = FastAPI()


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def home():
    return {
        "message": "AI Code Reviewer API is running"
    }


@app.post("/analyze")
def analyze(request: dict):
    code = request.get("code", "")

    if not code.strip():
        return {
            "success": False,
            "error": "No code provided",
            "issues": []
        }

    return analyze_code(code)
