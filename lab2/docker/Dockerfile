FROM python:3.11-slim-bookworm

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tshark \
        tcpdump \
        libpcap0.8 \
        gcc \
        git \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
        pandas \
        scikit-learn \
        matplotlib \
        seaborn \
        joblib \
        jupyterlab \
        cicflowmeter

WORKDIR /work
EXPOSE 8888
CMD ["jupyter", "lab", "--ip=0.0.0.0", "--port=8888", "--no-browser", "--allow-root", "--NotebookApp.token=lab2"]
