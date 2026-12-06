%define source_version 2.5-mec-3
%define ver 2.5.mec.3
%define name sendip

Summary: Command-line tool for assembling and sending IP packets
Name: %name
Version: %ver
Release: 1
License: GPL
Group: Applications/Internet
Source: http://www.earth.li/projectpurple/files/sendip-%{source_version}.tar.gz
URL: https://github.com/ptpt52/sendip
Vendor: Project Purple <projectpurple@earth.li>
Packager: Mike Ricketts <mike@earth.li>

%description
SendIP assembles IPv4 and IPv6 packets from loadable modules and a payload.
Modules provide options for individual header fields, including transport,
routing, IPv6 extension and IPsec fields. SendIP can transmit packets
through a raw socket or dump them for offline inspection.

%changelog
* Tue Dec  3 2002 Mike Ricketts <mike@earth.li>
- Update to version 2.3
- RIPng fixes
- Compile on archs requiring alignment

* Sat Oct 12 2002 Mike Ricketts <mike@earth.li>
- Update to version 2.2
- See CHANGES for a more complete list (there's even more than last time)

* Sun Feb 24 2002 Calum Selkirk <cselkirk@panix.com>
- changed /usr/share/man to %{_mandir} and added perl to edit Makefile 
  to refect this
- wrapped %discription to tw=78
- rm buildroot before install
- other minor tweeks

* Sat Feb 23 2002  Mike Ricketts <mike@earth.li>
- Update to version 2.1
- See CHANGES for a more complete list (there's a *lot*)

* Fri Nov 23 2001  Juan Antonio Martinez <jantonio@dit.upm.es>
- Made it FHS aware

* Tue Jul 10 2001  Mike Ricketts <mike@earth.li>
- Update to version 2.0
- See CHANGES for a more complete list

* Mon Dec 25 2000  Mike Ricketts <mike@earth.li>
- Updated to version 1.4
- RIP default
- bugfixes
- contrib

* Wed Nov 29 2000  Mike Ricketts <mike@earth.li>
- Updated to version 1.3
- IPv6, TCP options and other enhancements
- Bugfixes
- See CHANGES for more details

* Sun Oct 22 2000  Mike Ricketts <mike@earth.li>
- Updated to version 1.1
- RIP support (Richard Polton)
- Bugfixes

* Thu Jun 08 2000  Mike Ricketts <mike@earth.li>
- Updated to version 1.0

* Mon Apr 10 2000  Mike Ricketts <mike@earth.li>
- Minor specfile changes, merged with main sendip release

* Thu Apr 06 2000  Devlin Upton <devlin.upton@spectria.com>
- First RPM release.

%prep
%setup -n %{name}-%{source_version}

%build
make BINDIR="%{_bindir}" MANDIR="%{_mandir}/man1" LIBDIR="%{_libdir}/sendip"

%install
make BINDIR="%{_bindir}" MANDIR="%{_mandir}/man1" LIBDIR="%{_libdir}/sendip" \
     DESTDIR="%{buildroot}" install

%files
%defattr(-,root,root)
%doc VERSION README README.md README.mec CHANGES LICENSE TODO
%doc %{_mandir}/man1/sendip.1*
%attr(755,root,root) %{_bindir}/sendip
%attr(755,root,root) %{_libdir}/sendip/*.so
%dir %{_libdir}/sendip
