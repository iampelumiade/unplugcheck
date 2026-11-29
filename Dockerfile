# unplugcheck container image. Run with the host mounted read-only and no network:
#   docker run --rm --network none -v /:/host:ro unplugcheck scan --root /host
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN python -m pip install --no-cache-dir build && python -m build --wheel --outdir /wheels

FROM python:3.12-slim
LABEL org.opencontainers.image.title="unplugcheck" \
      org.opencontainers.image.description="Read-only residual-dependency auditor for self-hosted AI" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels \
    && useradd --system --uid 10001 --no-create-home unplugcheck
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER unplugcheck
ENTRYPOINT ["unplugcheck"]
CMD ["scan", "--root", "/host"]
