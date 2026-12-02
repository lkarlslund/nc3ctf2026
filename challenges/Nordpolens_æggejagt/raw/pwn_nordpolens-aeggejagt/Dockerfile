FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        socat ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -d /home/ctf -s /usr/sbin/nologin ctf

COPY aeggejagt /home/ctf/aeggejagt
COPY flag.txt /opt/julemanden/hemmelige-gaver/nordpol/flag.txt

RUN chmod 0755 /home/ctf/aeggejagt \
    && chmod 0644 /opt/julemanden/hemmelige-gaver/nordpol/flag.txt \
    && chown root:root /opt/julemanden/hemmelige-gaver/nordpol/flag.txt

USER ctf

EXPOSE 1337
CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:/home/ctf/aeggejagt,stderr"]
