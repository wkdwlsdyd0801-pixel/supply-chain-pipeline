# Image that the pipeline builds, signs and gates.
# WHY an ARG: a tag like python:3.12-slim can be re-pointed by whoever controls
# the registry. CI resolves the tag to its current digest and passes
# BASE_IMAGE=python:3.12-slim@sha256:<digest>, so the built image, its SBOM and
# its provenance all describe one immutable base. In a fork, commit that digest
# here and let Dependabot bump it.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION} HOST=0.0.0.0 PORT=8080 PYTHONDONTWRITEBYTECODE=1

# Non-root user: a compromised app cannot rewrite its own image layers.
RUN useradd --uid 10001 --no-create-home app
WORKDIR /srv
COPY app.py .
USER 10001

EXPOSE 8080
CMD ["python", "app.py"]
