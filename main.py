from fastapi.responses import HTMLResponse
from fastapi import FastAPI
import requests
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import declarative_base, sessionmaker

app = FastAPI()

engine = create_engine("sqlite:///./scans.db")
Session = sessionmaker(bind=engine)
Base = declarative_base()

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    url = Column(String)
    score = Column(Integer)

Base.metadata.create_all(engine)

@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <html>
    <head>
        <title>Security Scanner</title>
        <style>
            body {
                font-family: Arial;
                background: #0f172a;
                color: white;
                display: flex;
                justify-content: center;
                padding-top: 60px;
            }
            .card {
                background: #1e293b;
                padding: 30px;
                width: 380px;
                border-radius: 12px;
                box-shadow: 0 0 20px rgba(0,0,0,0.4);
            }
            input {
                width: 100%;
                padding: 12px;
                border-radius: 6px;
                border: none;
                margin-top: 10px;
            }
            button {
                width: 100%;
                padding: 12px;
                margin-top: 10px;
                border: none;
                border-radius: 6px;
                background: #38bdf8;
                font-weight: bold;
                cursor: pointer;
            }
            .bar {
                height: 18px;
                background: #334155;
                border-radius: 10px;
                margin-top: 15px;
                overflow: hidden;
            }
            .fill {
                height: 100%;
                width: 0%;
                transition: width 1s;
            }
            ul {
                margin-top: 15px;
                padding-left: 20px;
            }
        </style>
    </head>
    <body>
        <div class="card">
            <h2>🔐 Website Security Scanner</h2>
            <input id="url" placeholder="example.com">
            <button onclick="scan()">Scan Website</button>
            <div id="output"></div>
        </div>

        <script>
            async function scan() {
                const url = document.getElementById("url").value;
                const out = document.getElementById("output");
                out.innerHTML = "Scanning...";

                const res = await fetch(`/scan?url=${url}`);
                const data = await res.json();

                let color = "red";
                if (data.security_score >= 80) color = "green";
                else if (data.security_score >= 50) color = "orange";

                out.innerHTML = `
                    <h3>Score: ${data.security_score}/100</h3>
                    <div class="bar">
                        <div class="fill" style="width:${data.security_score}%; background:${color};"></div>
                    </div>
                `;
            }
        </script>
    </body>
    </html>
    """

@app.get("/scan")
def scan_site(url: str):
    if not url.startswith("http"):
        url = "https://" + url

    score = 100

    try:
        response = requests.get(url, timeout=5)

        if not response.url.startswith("https"):
            score -= 40

        headers = [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options"
        ]

        for h in headers:
            if h not in response.headers:
                score -= 10

        if score < 0:
            score = 0

        db = Session()
        db.add(Scan(url=url, score=score))
        db.commit()

        return {"security_score": score}

    except Exception as e:
        return {"error": str(e)}
    import os 
    if __name__== "__main__":
        import uvicorn
        uvicorn.run(  
            "main:app", 
            host="0.0.0.0",
            port=int(os.envion.get("PORT",8000))
        )