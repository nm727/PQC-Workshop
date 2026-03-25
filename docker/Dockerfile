FROM fedora:42

ARG LIBRESWAN_VERSION=5.3

ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN dnf install -y \
	python3-pip iproute iptables tcpdump procps-ng nss-tools \
	audit-libs-devel bison curl-devel flex gcc ldns-devel libcap-ng-devel \
	libevent-devel libseccomp-devel libselinux-devel make nspr-devel nss-devel \
	pam-devel pkgconfig systemd-devel unbound-devel xmlto tar gzip \
	&& dnf clean all

RUN curl -fsSL "https://download.libreswan.org/libreswan-${LIBRESWAN_VERSION}.tar.gz" -o /tmp/libreswan.tgz \
	&& tar -C /tmp -xzf /tmp/libreswan.tgz \
	&& make -C "/tmp/libreswan-${LIBRESWAN_VERSION}" base \
	&& make -C "/tmp/libreswan-${LIBRESWAN_VERSION}" install-base \
	&& ipsec --version | grep -E "Libreswan.*${LIBRESWAN_VERSION}" \
	&& rm -rf /tmp/libreswan.tgz "/tmp/libreswan-${LIBRESWAN_VERSION}"

RUN pip install --no-cache-dir qiskit qiskit-aer

COPY . /lab

WORKDIR /lab

CMD ["bash"]