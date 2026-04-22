import time
import json
import os
import logging
import signal
import sys
import torch
from sentence_transformers import SentenceTransformer, util
from fetcher import pull_logs
from agent_router import create_security_crew

# --- CONFIGURATION & LOGGING ---
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

CACHE_FILE = "semantic_cache.json"
MODEL_NAME = 'all-MiniLM-L6-v2'
SIMILARITY_THRESHOLD = 0.85

# Load model onto CPU (leveraging your i5-13600K's high clock speed)
logger.info(f"🤖 Loading {MODEL_NAME}...")
embed_model = SentenceTransformer(MODEL_NAME, device='cpu')

# Global variables for pre-computed embeddings
cached_messages = []
cached_embeddings = None
cache_data = {}

def load_knowledge_base():
    """Loads cache and pre-computes embeddings for fast lookup."""
    global cached_messages, cached_embeddings, cache_data
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'r') as f:
                cache_data = json.load(f)
                if cache_data:
                    cached_messages = list(cache_data.keys())
                    # Pre-calculate all embeddings once at startup
                    cached_embeddings = embed_model.encode(cached_messages, convert_to_tensor=True)
                    logger.info(f"💾 Knowledge base loaded: {len(cached_messages)} patterns indexed.")
        except Exception as e:
            logger.error(f"Failed to load cache: {e}")
    return cache_data

def save_knowledge_base():
    """Atomic write to prevent JSON corruption."""
    try:
        tmp_file = f"{CACHE_FILE}.tmp"
        with open(tmp_file, 'w') as f:
            json.dump(cache_data, f, indent=4)
        os.replace(tmp_file, CACHE_FILE)
    except IOError as e:
        logger.error(f"Storage error: {e}")

def find_semantic_match(new_log):
    """Vectorized search: compares 1 vs ALL in a single operation."""
    global cached_messages, cached_embeddings
    
    # Check if we have anything in the cache yet
    if cached_embeddings is None or len(cached_messages) == 0:
        return None

    # Vectorize the incoming log
    new_embedding = embed_model.encode(new_log, convert_to_tensor=True)

    # Compute similarity against all cached embeddings at once
    cosine_scores = util.cos_sim(new_embedding, cached_embeddings)[0]
    
    # Find the best match
    best_score_idx = torch.argmax(cosine_scores).item()
    best_score = cosine_scores[best_score_idx].item()

    if best_score > SIMILARITY_THRESHOLD:
        matched_text = cached_messages[best_score_idx]
        return cache_data[matched_text]
    
    return None

def main():
    logger.info("🚀 Smart Log Monitor is starting...")
    load_knowledge_base()

    # Handle Ctrl+C gracefully
    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))

    try:
        while True:
            events = pull_logs()
            
            for event in events:
                log_msg = event.get('message', '').strip()
                if not log_msg:
                    continue

                # 1. Semantic Check (Optimized Vector Search)
                cached_result = find_semantic_match(log_msg)
                
                if cached_result:
                    logger.info("🎯 Semantic Cache Hit! Pattern recognized in local memory.")
                    print(f"PREVIOUS KNOWLEDGE: {cached_result}\n")
                    continue

                # 2. AI Analysis
                logger.info("🔍 New Pattern Detected. Routing to AI Agent...")
                analysis = create_security_crew(log_msg)
                if not analysis:
                    continue

                # 3. Mutation Protocol (Manual Review)
                print(f"\n--- AI PROPOSED ANALYSIS ---\n{analysis}\n")
                
                # Check if we should allow manual interruption
                is_interactive = os.getenv("INTERACTIVE_MODE", "true").lower() == "true"
                final_result = str(analysis)

                if is_interactive:
                    try:
                        user_feedback = input("🛠️ Accept (Enter) | Or type Correction: ").strip()
                        if user_feedback:
                            final_result = f"[MANUAL_OVERRIDE] {user_feedback}"
                            logger.info("🧠 Mutation triggered! Updating memory with your correction.")
                    except EOFError:
                        pass

                # 4. Update Memory & Pre-compute new Embedding
                global cached_messages, cached_embeddings, cache_data
                cache_data[log_msg] = final_result
                save_knowledge_base()
                
                # Update local memory variables so the NEXT log in this same loop can find this one
                cached_messages.append(log_msg)
                new_emb = embed_model.encode(log_msg, convert_to_tensor=True).reshape(1, -1)
                
                if cached_embeddings is not None:
                    cached_embeddings = torch.cat((cached_embeddings, new_emb), dim=0)
                else:
                    cached_embeddings = new_emb
                
                logger.info("💾 Pattern committed to knowledge base.")

            logger.info("😴 Finished processing batch. Sleeping for 60 seconds...")
            time.sleep(60)

    except Exception as e:
        logger.error(f"Runtime Crash: {e}")
    finally:
        save_knowledge_base()

if __name__ == "__main__":
    main()
