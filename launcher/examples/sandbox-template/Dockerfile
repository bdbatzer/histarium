# The project image: the sandbox base plus the project's dependencies. Build it from this folder:
#   sudo docker build -t histarium-sandbox-<name>:latest /srv/histarium/sandboxes/<name>
# .dockerignore keeps sandbox.yaml (and .git) out of the build context, so no COPY can put it in the image.
FROM histarium-sandbox-base:latest

# Dependencies from a hash-pinned lockfile kept in this folder, for example:
# USER root
# COPY requirements.lock /tmp/requirements.lock
# RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock && rm /tmp/requirements.lock
# USER 1000:1000
