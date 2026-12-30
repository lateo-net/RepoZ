Name:           repoz
Version:        0.7.0
Release:        1%{?dist}
Summary:        Magasin de binaires autogéré pour réseaux air-gap
License:        MIT
URL:            https://github.com/repoz/repoz
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  golang >= 1.26

%description
RepoZ conserve des binaires déposés par les utilisateurs.
Il ne sert pas de proxy vers Internet.

%prep
%setup -q

%build
go build -o repoz ./cmd/repoz

%install
install -D -m 0755 repoz %{buildroot}/usr/local/bin/repoz
install -D -m 0644 deploy/repoz.service %{buildroot}%{_unitdir}/repoz.service
install -D -m 0640 config.example.json %{buildroot}%{_sysconfdir}/repoz/config.json
install -d -m 0750 %{buildroot}%{_sharedstatedir}/repoz
install -d -m 0750 %{buildroot}%{_localstatedir}/log/repoz

%pre
getent group repoz >/dev/null || groupadd -r repoz
getent passwd repoz >/dev/null || useradd -r -g repoz -d %{_sharedstatedir}/repoz -s /sbin/nologin repoz

%post
%systemd_post repoz.service

%preun
%systemd_preun repoz.service

%postun
%systemd_postun_with_restart repoz.service

%files
/usr/local/bin/repoz
%{_unitdir}/repoz.service
%config(noreplace) %{_sysconfdir}/repoz/config.json
%attr(0750,repoz,repoz) %dir %{_sharedstatedir}/repoz
%attr(0750,repoz,repoz) %dir %{_localstatedir}/log/repoz

%changelog
* Wed Dec 30 2026 RepoZ <repoz@localhost> - 0.7.0-1
- Paquet initial.
