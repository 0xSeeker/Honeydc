# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Samba as the file and RPC half of the fake domain controller. Built from Debian's source package (with its security
# fixes) plus windows.patch, because an unchanged Samba names itself to every scanner. Samba itself is GPL-3.0-or-later.
FROM debian:trixie-slim AS source
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && apt-get update \
 && apt-get install -y --no-install-recommends dpkg-dev ca-certificates && mkdir /src
WORKDIR /src
# hadolint ignore=DL3008
RUN apt-get source --download-only samba && dpkg-source -x samba_*.dsc samba

FROM debian:trixie-slim AS build
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config python3-dev perl libparse-yapp-perl libjson-perl \
    flex bison patch xsltproc zlib1g-dev libgnutls28-dev libjansson-dev libacl1-dev libattr1-dev libpopt-dev libpam0g-dev libldap-dev libcap-dev \
    libtasn1-6-dev libtasn1-bin libicu-dev libreadline-dev libbsd-dev python3-markdown python3-cryptography python3-dnspython \
 && rm -rf /var/lib/apt/lists/*
COPY --from=source /src/samba /src/samba
WORKDIR /src/samba
RUN ./configure --prefix=/usr --enable-fhs --sysconfdir=/etc --localstatedir=/var --libexecdir=/usr/libexec --with-privatedir=/var/lib/samba/private \
    --with-piddir=/run/samba --with-lockdir=/run/samba --with-sockets-dir=/run/samba --with-statedir=/var/lib/samba --with-cachedir=/var/cache/samba \
    --with-shared-modules='vfs_dfs_samba4,auth_samba4,!vfs_snapper' --disable-rpath --disable-rpath-install --disable-cups --disable-iprint --disable-avahi \
    --disable-spotlight --disable-glusterfs --disable-cephfs --without-systemd --without-gpgme --without-ldb-lmdb --without-libarchive \
    --without-smb1-server --without-regedit --without-automount --without-quotas --without-utmp
COPY windows.patch /src/
# "nice": compiling must not slow down a decoy that already runs on this machine
RUN patch -p1 --fuzz=0 < /src/windows.patch && nice -n 19 make -j"$(nproc)" && DESTDIR=/out make install \
 && find /out -type f \( -name '*.so*' -o -perm -100 \) -exec strip --strip-unneeded {} + 2>/dev/null; test -x /out/usr/sbin/samba

FROM debian:trixie-slim
# hadolint ignore=DL3008
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends python3 libpython3.13 python3-markdown python3-cryptography libgnutls30t64 \
    libjansson4 libacl1 libattr1 libpopt0 libpam0g libldap2 libcap2 libtasn1-6 libicu76 libreadline8t64 libbsd0 zlib1g && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /log /share /world /srv/c
COPY --from=build /out/ /
COPY provision.py run.sh /opt/
RUN ldconfig && samba --version && python3 -c "import samba.samdb"
CMD ["/bin/sh", "/opt/run.sh", "/world/world.json"]
