# KEV tracker: a small, dependency-free Python job.
# Pinned by digest so every build uses the exact same base image;
# Dependabot opens a PR when a newer one is published.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY config.toml ./
COPY kev_tracker/ ./kev_tracker/

# Run as an unprivileged user, never as root.
RUN useradd --system --uid 10001 --no-create-home kev
USER 10001

# Output goes to /out; mount a folder there.
ENTRYPOINT ["python", "-m", "kev_tracker", "--out", "/out"]
