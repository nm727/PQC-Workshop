FROM fedora:42

RUN dnf install -y python3-pip iproute iptables tcpdump procps-ng libreswan nss-tools && dnf clean all

RUN pip install --no-cache-dir qiskit qiskit-aer

COPY . /lab

WORKDIR /lab

CMD ["bash"]