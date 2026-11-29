# Airgapped install

docker-examiner never uses the network and needs only Python 3.11 or newer.

## What to carry across

From the release page: `docker-examiner.pyz` and `SHA256SUMS`. Check them with `sha256sum -c SHA256SUMS --ignore-missing`; build provenance: `gh attestation verify docker-examiner.pyz --repo overcuriousity/docker-examiner`.

## Install

```sh
install -m 0755 docker-examiner.pyz ~/.local/bin/docker-examiner
docker-examiner /mnt/evidence/var/lib/docker list
```

## Update and rollback

Replace the file; keep the previous one to roll back.

## Offline build

From a source checkout: `python3 -m zipapp` over `docker_forensics.py` and `docker_tui.py` with `-m docker_forensics:main`, as in `.github/workflows/release.yml`.
