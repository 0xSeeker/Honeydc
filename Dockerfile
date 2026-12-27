# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
FROM python:3.15-alpine
COPY requirements.txt /tmp/requirements.txt
# apk upgrade: take the base image's pending security fixes at build time (Trivy gates on fixable HIGH/CRITICAL).
# pip is removed afterwards: the decoy never installs anything.
RUN apk upgrade --no-cache \
 && pip install --no-cache-dir --root-user-action=ignore -r /tmp/requirements.txt \
 && pip uninstall -y --root-user-action=ignore pip && rm /tmp/requirements.txt \
 && addgroup -g 2000 honeydc && adduser -S -D -H -u 2000 -G honeydc -h /opt/honeydc honeydc \
 && mkdir -p /data/honeydc/log && chown -R 2000:2000 /data/honeydc
COPY src/honeydc /opt/honeydc/honeydc
WORKDIR /opt/honeydc
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HDC_DATA_DIR=/data/honeydc
USER 2000:2000
EXPOSE 53 53/udp 80 88 88/udp 389 389/udp 464 464/udp 636 3268 3269 3389 5985 9389
# No container health probe on purpose: a probe connection would itself be logged as an attack.
CMD ["python3", "-m", "honeydc"]
