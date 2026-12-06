FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir '.[mqtt]'
RUN mkdir -p /results && chown 10001:10001 /results
USER 10001:10001
ENTRYPOINT ["python", "-m", "iot_defense.cli"]
