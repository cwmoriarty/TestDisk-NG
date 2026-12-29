SUBDIRS = zh_CN

EXTRA_DIST = testdisk.8.in photorec.8.in fidentify.8.in qphotorec.8.in

man_MANS = testdisk.8 photorec.8 fidentify.8
if USEQT
  man_MANS += qphotorec.8
endif

install-data-hook:
	cd $(DESTDIR)$(man8dir) && $(LN_S) -f testdisk.8 testdisk-ng.8 && $(LN_S) -f photorec.8 photorec-ng.8

uninstall-hook:
	rm -f $(DESTDIR)$(man8dir)/testdisk-ng.8 $(DESTDIR)$(man8dir)/photorec-ng.8
