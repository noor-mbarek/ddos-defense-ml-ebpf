#!/bin/bash
set -x
docker compose -f "$(dirname "$0")/docker/compose.yaml" down --rmi all --volumes 2>/dev/null
docker rmi lab2-ml:latest python:3.11-slim-bookworm 2>/dev/null
docker builder prune -f
