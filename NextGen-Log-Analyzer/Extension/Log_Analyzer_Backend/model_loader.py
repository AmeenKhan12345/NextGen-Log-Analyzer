import pandas as pd
from sentence_transformers import SentenceTransformer, util

# Load model
model = SentenceTransformer("sentence-transformers/all-mpnet-base-v2")

# Load and normalize dataset
df = pd.read_excel("data/merge3.xlsx")
df.columns = df.columns.str.strip().str.lower()
corpus = df['anomaly'].tolist()
solutions = df['solution'].tolist()
corpus_embeddings = model.encode(corpus, show_progress_bar=True)

def analyze_log(log: str, top_k: int = 3):
    query_embedding = model.encode(log)
    scores = util.cos_sim(query_embedding, corpus_embeddings)[0]
    top_results = scores.topk(k=min(top_k, len(scores)))
    
    results = []
    for score, idx in zip(top_results.values, top_results.indices):
        results.append({
            "anomaly": corpus[idx],
            "solution": solutions[idx],
            "confidence": float(score)
        })
    return results
