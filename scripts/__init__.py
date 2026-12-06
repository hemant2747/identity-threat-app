"""scripts/ - command-line tools, run as modules from the repository root:

    python -m scripts.ingest_knowledge [--force]   build the knowledge vectors (JSON file or MongoDB)
    python -m scripts.doctor                       check the configured LLM, embeddings and vector store
    python -m scripts.demo [--decision reject]     end-to-end run in the terminal
    python -m scripts.a6_scale [--users N]         timings and false positives at larger tenant sizes
"""
