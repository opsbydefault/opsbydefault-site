# KEV tracker: a small, dependency-free Python job.
# Pinned by digest so every build uses the exact same base image;
# Dependabot opens a PR when a newer one is published.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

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
