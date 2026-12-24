FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv==0.12.4
WORKDIR /app
# Pickled scikit-learn/LightGBM artifacts must load with the versions that
# trained them, so install the lockfile rather than the pyproject ranges.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache
COPY ndr ./ndr
RUN uv sync --frozen --no-dev --no-editable --no-cache
ENV PATH="/app/.venv/bin:$PATH"
# Model artifacts are produced per split by `ndr lab-train` and mounted at
# runtime; the image ships code only.
ENTRYPOINT ["ndr"]
