# The Ansible image of the scenarios, which applies realm/ with the same play that the installations run
# from the tooling image of the set (Identity ADR 0009, Q11 of the plan). Every part is pinned: Python by
# the index digest of python:3.13-slim, ansible-core and every package it needs at exact versions in
# requirements.txt, and the collection middleware_automation.keycloak at the version of requirements.yml,
# without the collections it names for its roles, which the play does not use: its modules import only
# the collection itself. The tooling image takes Python by the same digest and reads the two files, so
# the three change here, and the digest in deploy/tooling/Dockerfile of the parent repository with them.
FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
COPY requirements.txt requirements.yml /tmp/
RUN pip install --no-cache-dir --no-deps -r /tmp/requirements.txt \
    && ansible-galaxy collection install --no-deps -p /usr/share/ansible/collections -r /tmp/requirements.yml
USER 65532:65532
ENV HOME=/tmp ANSIBLE_LOCAL_TEMP=/tmp/.ansible ANSIBLE_HOME=/tmp/.ansible ANSIBLE_PYTHON_INTERPRETER=auto_silent
