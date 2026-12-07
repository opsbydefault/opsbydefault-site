# KEV tracker: a small, dependency-free Python job.
# Pinned by digest so every build uses the exact same base image;
# Dependabot opens a PR when a newer one is published.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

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
