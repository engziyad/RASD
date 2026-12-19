# A clean machine for one job: rebuild RASD's public results from their sources and compare them with the
# published fingerprint.
#
#   docker build -t rasd-reproduce . && docker run --rm rasd-reproduce
#
# The run downloads the pinned public datasets (about 700 MB), verifies every SHA-256, replays every rule
# and prints REPRODUCED or DIFFERENT. Nothing is sent anywhere.
FROM python:3.12-slim

ARG RASD_COMMIT=unknown
ENV RASD_COMMIT=${RASD_COMMIT} NO_BANNER=1 PYTHONDONTWRITEBYTECODE=1

WORKDIR /rasd
COPY . /rasd
RUN pip install --no-cache-dir -e ".[datasets]"

ENTRYPOINT ["rasd"]
CMD ["reproduce"]
