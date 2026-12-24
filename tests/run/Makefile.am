if GNUTLS
TLSSRC = $(top_srcdir)/crypto-gnutls.c $(top_srcdir)/crypto-gnutls.h $(top_srcdir)/buffer.c $(top_srcdir)/buffer.h
else
TLSSRC =
endif
if CWRAP
TESTS_ENVIRONMENT=$(srcdir)/cwrap_test
else
TESTS_ENVIRONMENT=$(srcdir)/simple_test
endif
TESTS = cfg1 cfgmulti cfgnew cfgsize write flush integrity dirconfig list inetd \
	rowrite tree rotree unix integrityhuge handshake tls tlswrongcert tlshuge \
	connstatus nlconnect persist writezeroes syncerror waitfileflush \
	cowoffsets waitfileoffsets cowlastpage waitfilelastpage discardunsent \
	tlsdiscard persistnonetlink
XFAIL_TESTS=@RUN_XFAIL@
check_PROGRAMS = nbd-tester-client
nbd_tester_client_SOURCES = nbd-tester-client.c
nodist_nbd_tester_client_SOURCES = cliserv.c
nbd_tester_client_CFLAGS = @CFLAGS@ @GLIB_CFLAGS@
nbd_tester_client_CPPFLAGS = -I$(top_srcdir)
nbd_tester_client_LDADD = @GLIB_LIBS@
if GNUTLS
nodist_nbd_tester_client_SOURCES += buffer.c crypto-gnutls.c
nbd_tester_client_CFLAGS += @GnuTLS_CFLAGS@
nbd_tester_client_LDADD += @GnuTLS_LIBS@
endif
DISTCLEANFILES = buffer.c crypto-gnutls.c cliserv.c
CLEANFILES = libnl_mock.so libsync_mock.so libioctl_mock.so
EXTRA_DIST = integrity-test.tr integrityhuge-test.tr simple_test cwrap_test certs/client-key.pem certs/client-cert.pem certs/server-cert.pem certs/ca-cert.pem certs/ca.info certs/client.info certs/server-key.pem certs/ca-key.pem certs/server.info certs/README.md certs/selfsigned-cert.pem certs/selfsigned-key.pem libnl_mock.c libsync_mock.c libioctl_mock.c
cfg1:
cfgmulti:
cfgnew:
cfgsize:
write:
flush:
integrity:
integrityhuge:
dirconfig:
list:
rowrite:
tree:
rotree:
unix:
inetd:
handshake:
tls:
tlshuge:
tlswrongcert:
nlconnect: libnl_mock.so
connstatus: libnl_mock.so
persist: libnl_mock.so
writezeroes:
syncerror: libsync_mock.so
waitfileflush: libsync_mock.so
cowoffsets:
waitfileoffsets:
cowlastpage:
waitfilelastpage:
discardunsent: libnl_mock.so
tlsdiscard:
persistnonetlink: libioctl_mock.so

libnl_mock.so: libnl_mock.c
	$(CC) -fPIC -shared -o $@ $< -ldl @LIBNL3_CFLAGS@ @LIBNL3_LIBS@

libsync_mock.so: libsync_mock.c
	$(CC) -fPIC -shared -o $@ $< -ldl

libioctl_mock.so: libioctl_mock.c
	$(CC) -fPIC -shared -o $@ $< -ldl
