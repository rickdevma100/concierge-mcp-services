FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Pre-download lightweight 384-dim ONNX embedding model (BAAI/bge-small-en-v1.5) so pods
# run offline with readOnlyRootFilesystem: true and zero cold-start download delay.
ENV FASTEMBED_CACHE_PATH=/opt/fastembed_cache
RUN mkdir -p /opt/fastembed_cache \
    && python -c "from fastembed import TextEmbedding; list(TextEmbedding('BAAI/bge-small-en-v1.5', cache_dir='/opt/fastembed_cache').embed(['warmup']))" \
    && chmod -R a+rX /opt/fastembed_cache

COPY migrations /app/migrations
COPY app /app/app
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.mcp_server:app", "--host", "0.0.0.0", "--port", "8000"]
