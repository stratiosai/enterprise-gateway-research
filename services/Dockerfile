FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && mkdir -p /var/lib/records \
    && chown 10001:10001 /var/lib/records \
    && chmod 700 /var/lib/records
COPY __init__.py /app/services/__init__.py
COPY shared/ /app/services/shared/
COPY records/ /app/services/records/
COPY catalog_mcp/ /app/services/catalog_mcp/
COPY transport_mcp/ /app/services/transport_mcp/
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["gunicorn", "--no-control-socket", "--bind", "0.0.0.0:8080", "--workers", "1", "--threads", "4", "--timeout", "55"]
