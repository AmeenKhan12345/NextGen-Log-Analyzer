from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sentence_transformers import SentenceTransformer, util
import pandas as pd

app = FastAPI()

# ✅ CORS setup — allows your browser extension to call the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["chrome-extension://ndknmcppieijneiamafaanfncagjiphn"],  # use "*" temporarily for testing if needed
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ✅ Load model and Excel-based knowledge base
model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")
df = pd.read_excel(r"C:\Users\DELL\Desktop\Solvex Hackathon\merge4.xlsx")
df.columns = df.columns.str.strip().str.lower()
corpus_embeddings = model.encode(df["anomaly"].tolist(), show_progress_bar=True)

# ✅ Input model
class LogRequest(BaseModel):
    message: str

# ✅ Endpoint
@app.post("/analyze")
def analyze_log(log: LogRequest):
    query_embedding = model.encode(log.message)
    scores = util.cos_sim(query_embedding, corpus_embeddings)[0]
    top_k = min(3, len(scores))
    top_results = scores.topk(k=top_k)

    suggestions = []
    for score, idx in zip(top_results.values, top_results.indices):
        suggestions.append({
            "root_cause": df.iloc[int(idx)]['anomaly'],
            "solution": df.iloc[int(idx)]['solution'],
            "confidence": float(score)
        })

    return {"suggestions": suggestions}
