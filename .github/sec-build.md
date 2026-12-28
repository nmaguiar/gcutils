```yaml
╭ [0]  ╭ Target: nmaguiar/gcutils:build (alpine 3.26.0_alpha20261225) 
│      ├ Class : os-pkgs 
│      ╰ Type  : alpine 
├ [1]  ╭ Target         : Java 
│      ├ Class          : lang-pkgs 
│      ├ Type           : jar 
│      ├ Packages        
│      ╰ Vulnerabilities ─ [0] ╭ VulnerabilityID : CVE-2026-142242 
│                              ├ VendorIDs                           
│                              │                  ───────────────────
│                              │                  GHSA-j78m-9g88-c867
│                              ├ PkgName         : io.jsonwebtoken:jjwt-impl 
│                              ├ PkgPath         : openaf/openaf.jar 
│                              ├ PkgIdentifier    ╭ PURL: pkg:maven/io.jsonwebtoken/jjwt-impl@0.13.0 
│                              │                  ╰ UID : fb75cc968ac3dc0d 
│                              ├ InstalledVersion: 0.13.0 
│                              ├ Status          : affected 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ SeveritySource  : ghsa 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-142242 
│                              ├ DataSource       ╭ ID  : ghsa 
│                              │                  ├ Name: GitHub Security Advisory Maven 
│                              │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                              │                          cosystem%3Amaven 
│                              ├ Fingerprint     : sha256:346e8baf630f6d2192d0cc464c5d3326b0389767313cc4fc19a99
│                              │                   228d0ec0334 
│                              ├ Title           : JWT vulnerable to memory exhaustion through unbounded JWE
│                              │                   decompression 
│                              ├ Description     : JJWT through 0.13.0 contains an unbounded decompression
│                              │                   vulnerability in DefaultJwtParser that allows
│                              │                   unauthenticated remote attackers to exhaust memory by
│                              │                   submitting highly compressible JWEs. Attackers who know the
│                              │                   recipient's public key can craft small DEF or GZIP
│                              │                   compressed JWEs using RSA-OAEP, RSA1_5 or ECDH-ES that
│                              │                   inflate to hundreds of megabytes, causing OutOfMemoryError
│                              │                   and denial of service. 
│                              ├ Severity        : HIGH 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-409
│                              ├ VendorSeverity   ─ ghsa: 3 
│                              ├ CVSS             ─ ghsa ╭ V3Vector : CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/
│                              │                         │            A:H 
│                              │                         ├ V40Vector: CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI
│                              │                         │            :N/VA:H/SC:N/SI:N/SA:N 
│                              │                         ├ V3Score  : 5.9 
│                              │                         ╰ V40Score : 8.2 
│                              ├ References       ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              │                  ...
│                              ├ PublishedDate   : 2026-12-02T17:17:48.28Z 
│                              ╰ LastModifiedDate: 2026-12-04T16:29:40.94Z 
├ [2]  ╭ Target  : Python 
│      ├ Class   : lang-pkgs 
│      ├ Type    : python-pkg 
│      ╰ Packages 
├ [3]  ╭ Target         : usr/bin/prometheus 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : f67f7c59c3ba4ebf 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:230a6bed291d4077e2b1dae2a840f01fa4b3154942cf1a5bb90a0
│                        │     │                   39d512563e2 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : f67f7c59c3ba4ebf 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ff53b517a0692675cff77bb4ae1bb186f46b0404c802b4a8e1e1b
│                        │     │                   e88367304cd 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 2076d26db3c2c4fa 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:245c599e1861810725d2f2fb1c8afab9d6283dfac9333b203ac43
│                        │     │                   6fc47bc5030 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 2076d26db3c2c4fa 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cf10c822615614282ec2442adee8c27d52b0d4b3cdeba593ea9e2
│                        │     │                   f69ea9117a7 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 2076d26db3c2c4fa 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5a3d09205478f704199a902710aebfc69ade68752ab4d52cd1bc1
│                        │     │                   c356990c0e3 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 2076d26db3c2c4fa 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f7453b116f0447dae55705f68acbd1b5842136911774a5e14bc02
│                        │     │                   0473edfd7e0 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 2076d26db3c2c4fa 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d2eb84805e8be631a177a7d7a24e9165985fedf58a3e2edbf1641
│                        │     │                   32c801bfe19 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7052
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : 2076d26db3c2c4fa 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:031a58aaca0bfc41543c035653cdcb0e2a4580720cfd34a7d4fb7
│                              │                   f14f94849fb 
│                              ├ Title           : A malicious backend returning a very large number of
│                              │                   trailers could ca ... 
│                              ├ Description     : A malicious backend returning a very large number of
│                              │                   trailers could cause excessive consumption in ReverseProxy,
│                              │                   due to inefficient trailer deduplication in the net/http
│                              │                   server. The server now handles deduplication of large
│                              │                   numbers of trailers more efficiently. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-407
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ├ azure      : 2 
│                              │                  ├ bitnami    : 3 
│                              │                  ├ oracle-oval: 3 
│                              │                  ╰ ubuntu     : 2 
│                              ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 7.5 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                              │                  https://github.com/golang/go/issues/82948                    
│                              │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                              │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                              │                  https://go.dev/cl/862201                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868107                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868481                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868821                                     
│                              │                                                                               
│                              │                  https://go.dev/issue/82948                                   
│                              │                                                                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                              │                                                                               
│                              │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                              │                                                                               
│                              │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                              │                                                                               
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                              │                                                                               
│                              │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                              │                                                                               
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                              ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                              ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
├ [4]  ╭ Target         : usr/bin/promtool 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : a8645639107d0123 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4e5e1a6095e3f6acc0f8f46b663247d45bb4366be82e459cf50cb
│                        │     │                   351ec6536cc 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : a8645639107d0123 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:aab36c792be0c6dceb0b39fbffb3bda03f53479a329e2c5519069
│                        │     │                   29cb2a41ab2 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                       
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7b12f8df09f746bf54a9b8d929c1028a305f6ffada453ed024c27
│                        │     │                   ee07c7e8e53 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ab5c12a461d17ad1b204ea69249fa5f7e26c00e0e0f1f5402f094
│                        │     │                   a9c3a79a046 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c6b51229bb73644270f25e55d8a1a8cc57558ffc6f5606c2164fa
│                        │     │                   8fd96345e15 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c369fef396e7340458c1e5e403913a0bae756e56cad39ceb7a557
│                        │     │                   6ff9bdf2620 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8b4ddc62f46abcaba3d3ff868b34c6166bcfbe42ad664e137e31a
│                        │     │                   1b0de1a546b 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7052
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : 7aa912e51a881ac2 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:2d67a02140a2c2585af480d3430c731fb2d3974c9b522ce85f426
│                              │                   5384b5a6222 
│                              ├ Title           : A malicious backend returning a very large number of
│                              │                   trailers could ca ... 
│                              ├ Description     : A malicious backend returning a very large number of
│                              │                   trailers could cause excessive consumption in ReverseProxy,
│                              │                   due to inefficient trailer deduplication in the net/http
│                              │                   server. The server now handles deduplication of large
│                              │                   numbers of trailers more efficiently. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-407
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ├ azure      : 2 
│                              │                  ├ bitnami    : 3 
│                              │                  ├ oracle-oval: 3 
│                              │                  ╰ ubuntu     : 2 
│                              ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 7.5 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                              │                  https://github.com/golang/go/issues/82948                    
│                              │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                              │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                              │                  https://go.dev/cl/862201                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868107                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868481                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868821                                     
│                              │                                                                               
│                              │                  https://go.dev/issue/82948                                   
│                              │                                                                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                              │                                                                               
│                              │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                              │                                                                               
│                              │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                              │                                                                               
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                              │                                                                               
│                              │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                              │                                                                               
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                              ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                              ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
├ [5]  ╭ Target  : usr/share/grafana/bin/grafana 
│      ├ Class   : lang-pkgs 
│      ├ Type    : gobinary 
│      ╰ Packages 
├ [6]  ╭ Target         : usr/share/grafana/data/plugins-bundled/cloudwatch/gpx_grafana_cloudwatch_datasource_l
│      │                  inux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 23e09d53fc4874a0 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:906ea856405434fc6154feeec71cff44bf1debb9b2fad51cd67f7
│                        │     │                   d4e592a2a4b 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 23e09d53fc4874a0 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b85f085645eea197565e8ae2fb9501f081e2fe8a37b67409a8c19
│                        │     │                   c6abb280d61 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e60b404967b8218fb2e500594bf105c95c28d69b6ac1249bb92ce
│                        │     │                   7ede87277ff 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a09188a22ffc4210123a5907688d66e546a4ab7e76a5a173d940f
│                        │     │                   22d9d8b4cc1 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ffb2d570fafc65ac8d3202ea0639e811a97de0f31f68d265052e7
│                        │     │                   fdcf0289eb0 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:26044062c55ac5a5be9df0dc339293723e8e70b840205b9bea984
│                        │     │                   b47d03e2370 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:73c988cc648c0b643c0099e495843b3a6da8a43cf39d5ee77a4b3
│                        │     │                   71699ac6bd3 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e0eb1e5abec5cc1b348362c07a8f3c0a6eb2eefef972edfd4c98e
│                        │     │                   54cfbf3128f 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 1dd1a71c78bd7fc2 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:989c0ea5815755511122b1a8f4813f6ce6e885b30b540f44759c1
│                              │                   44b2e1baeac 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [7]  ╭ Target  : usr/share/grafana/data/plugins-bundled/elasticsearch/gpx_grafana_elasticsearch_datasource_li
│      │           nux_amd64 
│      ├ Class   : lang-pkgs 
│      ├ Type    : gobinary 
│      ╰ Packages 
├ [8]  ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-azure-monitor-datasource/gpx_grafana-a
│      │                  zure-monitor-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3223d7f2ba7341350ea1744be15fd2c861ae40ac10242398e33bc
│                        │     │                   48d72ee659c 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5ec718bc7413bb0e42824cf237c28d4c92c5ad8863087e35a87ba
│                        │     │                   8dbc158dd3b 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fb34e9271ba64a174b0f2115a776fcd722b753cfa0089131b1177
│                        │     │                   bced70e8639 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bcd019da52986fbb9b33f64c1c2b5045914b51da51d192feb2eee
│                        │     │                   d0ef7952ad5 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2b921af592208ddeacd7ed34a4602cbe36fa96f08d2629156219c
│                        │     │                   6098a1ceed0 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [5] ╭ VulnerabilityID : CVE-2026-97047 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7052
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : e49cd6d72da35608 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:c276868c4e02f5de232f79c279c359dfa764db8f0778ef94b12ab
│                              │                   3e65552019e 
│                              ├ Title           : A malicious backend returning a very large number of
│                              │                   trailers could ca ... 
│                              ├ Description     : A malicious backend returning a very large number of
│                              │                   trailers could cause excessive consumption in ReverseProxy,
│                              │                   due to inefficient trailer deduplication in the net/http
│                              │                   server. The server now handles deduplication of large
│                              │                   numbers of trailers more efficiently. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-407
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ├ azure      : 2 
│                              │                  ├ bitnami    : 3 
│                              │                  ├ oracle-oval: 3 
│                              │                  ╰ ubuntu     : 2 
│                              ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 7.5 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                              │                  https://github.com/golang/go/issues/82948                    
│                              │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                              │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                              │                  https://go.dev/cl/862201                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868107                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868481                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868821                                     
│                              │                                                                               
│                              │                  https://go.dev/issue/82948                                   
│                              │                                                                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                              │                                                                               
│                              │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                              │                                                                               
│                              │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                              │                                                                               
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                              │                                                                               
│                              │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                              │                                                                               
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                              ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                              ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
├ [9]  ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-postgresql-datasource/gpx_grafana_post
│      │                  gresql_datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : c719c9841694b3c7 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:331f4ac6a487db5159b42940293aa3ec10773f68385a6a3de7369
│                        │     │                   21b346611c3 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : c719c9841694b3c7 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d6d93176556819ee828bf167eec582f7babd6b10603bcc3e3578d
│                        │     │                   e92d891b0e8 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : d7ed3c85d3a78e0a 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bcd69fa5d7555cb403980c386dce782a1fe79a1a71c9ae709fc94
│                        │     │                   d40bd856495 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : d7ed3c85d3a78e0a 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6e951543776bf0e8b91c6d215fbecd6b646614cc61628b1f79193
│                        │     │                   8da464f50e1 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : d7ed3c85d3a78e0a 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:81f98d0aead4b58e79fc75b58db938dde01de72c4271258ca6394
│                        │     │                   f213d11c3ad 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : d7ed3c85d3a78e0a 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ea1258ba8fbed21110fe30622a798373f76e329ccc244cd717cbb
│                        │     │                   882415ff539 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : d7ed3c85d3a78e0a 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2a1eaa90023213c503038f2f8812ec70067338bde237725b2bcd1
│                        │     │                   b574661e2e3 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7052
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : d7ed3c85d3a78e0a 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:02ab8d87d9138abafe7314b28968d8fe27f14a2d74231b04419a4
│                              │                   ac2981b9c82 
│                              ├ Title           : A malicious backend returning a very large number of
│                              │                   trailers could ca ... 
│                              ├ Description     : A malicious backend returning a very large number of
│                              │                   trailers could cause excessive consumption in ReverseProxy,
│                              │                   due to inefficient trailer deduplication in the net/http
│                              │                   server. The server now handles deduplication of large
│                              │                   numbers of trailers more efficiently. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-407
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ├ azure      : 2 
│                              │                  ├ bitnami    : 3 
│                              │                  ├ oracle-oval: 3 
│                              │                  ╰ ubuntu     : 2 
│                              ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 7.5 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                              │                  https://github.com/golang/go/issues/82948                    
│                              │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                              │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                              │                  https://go.dev/cl/862201                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868107                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868481                                     
│                              │                                                                               
│                              │                  https://go.dev/cl/868821                                     
│                              │                                                                               
│                              │                  https://go.dev/issue/82948                                   
│                              │                                                                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                              │                                                                               
│                              │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                              │                                                                               
│                              │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                              │                                                                               
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                              │                                                                               
│                              │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                              │                                                                               
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                              ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                              ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
├ [10] ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-pyroscope-datasource/gpx_grafana-pyros
│      │                  cope-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 290f16d4816f4fb7 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c443502d260dbf2a529562c27fbb233129106a286fe448e126742
│                        │     │                   74f1aa801e3 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 290f16d4816f4fb7 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cf127cf114156caaa73fe1c90c1b83a01149374ab836859a10a33
│                        │     │                   43f0db965f5 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 85ec2cf042eec6bd 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:748f6a99ef67f61f5d6d171241011099671f1213f96d962faa2fe
│                        │     │                   8151f10c933 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 85ec2cf042eec6bd 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b87192f326b1e4541ddb6242486cb8240c57db103f6eead10acd1
│                        │     │                   6c9617c18af 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 85ec2cf042eec6bd 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5129cf9e302b376626cb937ffb58a222a4c325e2432e1a0f12eb0
│                        │     │                   158462c3719 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 85ec2cf042eec6bd 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6162069e9f33f3165498d48f1db0ac595d4f168d2223923774c55
│                        │     │                   4ac3c881741 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 85ec2cf042eec6bd 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d0fc9653ca03bfcfbba177ae6ada25cdbf7641e6440b173b3350d
│                        │     │                   b5938eba728 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 85ec2cf042eec6bd 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:82efe280c92c0c5c50fde2d48359fd5fd73c633ac463bf7d3a6b8
│                        │     │                   a08ff1ee662 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 85ec2cf042eec6bd 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:a3289bd9741e8458ba7d4b55732e2c7b0b7d12e17b130b5e9ac61
│                              │                   f4b4a21d2d0 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [11] ╭ Target         : usr/share/grafana/data/plugins-bundled/influxdb/gpx_grafana_influxdb_datasource_linux
│      │                  _amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-128085 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-q7gw-24fr-5p69
│                        │      ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │      │                  ╰ UID : 19fa76dbda72d56d 
│                        │      ├ InstalledVersion: v1.45.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:af4e181b096500ecd5cf6924ebdc367a8c2df32247795d4b8815
│                        │      │                   857058e17386 
│                        │      ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │      │                   go.opentelemetry.io/otel/sdk/log:
│                        │      │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │      │                    Service via attribute truncation bypass using Unicode
│                        │      │                   replacement characters 
│                        │      ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │      │                    From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │      │                   version 1.35.0 until version 1.47.0, the
│                        │      │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │      │                    truncation paths in sdk/internal/attrnorm,
│                        │      │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │      │                   valid U+FFFD replacement characters. This is a distinct
│                        │      │                   incomplete-fix defect in the replacement truncation code
│                        │      │                   introduced by the remediation for CVE-2026-81869. Values
│                        │      │                   composed of or dominated by those characters can therefore
│                        │      │                   exceed the configured character and memory bound in span,
│                        │      │                   log-record, and auto-instrumentation trace attributes.
│                        │      │                   Attacker-controlled telemetry attributes can increase
│                        │      │                   retained memory and pipeline pressure, while
│                        │      │                   confidentiality and integrity are not affected. This issue
│                        │      │                   is fixed in version 1.47.0. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-135
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ amazon: 2 
│                        │      │                  ├ azure : 2 
│                        │      │                  ├ ghsa  : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                  │        │           N/A:L 
│                        │      │                  │        ╰ V3Score : 5.3 
│                        │      │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:L 
│                        │      │                           ╰ V3Score : 5.3 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-128085      
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-128085             
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go          
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/commit/01
│                        │      │                  7b08c7f1018b619991aaf6b2299d4beb9da1d3                      
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/releases/
│                        │      │                  tag/sdk/log/v1.47.0                                         
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/releases/
│                        │      │                  tag/sdk/v1.47.0                                             
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/releases/
│                        │      │                  tag/trace/v1.47.0                                           
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/security/
│                        │      │                  advisories/GHSA-q7gw-24fr-5p69                              
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085            
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-128085            
│                        │      ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T21:55:18.98Z 
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-128085 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-q7gw-24fr-5p69
│                        │      ├ PkgID           : go.opentelemetry.io/otel/trace@v1.45.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/trace 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/trace@v1.45.0 
│                        │      │                  ╰ UID : 46e1f3578d0ac3d5 
│                        │      ├ InstalledVersion: v1.45.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:09abb8f7789aa1bef46935c2dfb22dd8a5281d5d64fbf3b303cd
│                        │      │                   93352dd28b1a 
│                        │      ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │      │                   go.opentelemetry.io/otel/sdk/log:
│                        │      │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │      │                    Service via attribute truncation bypass using Unicode
│                        │      │                   replacement characters 
│                        │      ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │      │                    From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │      │                   version 1.35.0 until version 1.47.0, the
│                        │      │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │      │                    truncation paths in sdk/internal/attrnorm,
│                        │      │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │      │                   valid U+FFFD replacement characters. This is a distinct
│                        │      │                   incomplete-fix defect in the replacement truncation code
│                        │      │                   introduced by the remediation for CVE-2026-81869. Values
│                        │      │                   composed of or dominated by those characters can therefore
│                        │      │                   exceed the configured character and memory bound in span,
│                        │      │                   log-record, and auto-instrumentation trace attributes.
│                        │      │                   Attacker-controlled telemetry attributes can increase
│                        │      │                   retained memory and pipeline pressure, while
│                        │      │                   confidentiality and integrity are not affected. This issue
│                        │      │                   is fixed in version 1.47.0. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-135
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ amazon: 2 
│                        │      │                  ├ azure : 2 
│                        │      │                  ├ ghsa  : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                  │        │           N/A:L 
│                        │      │                  │        ╰ V3Score : 5.3 
│                        │      │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:L 
│                        │      │                           ╰ V3Score : 5.3 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-128085      
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-128085             
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go          
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/commit/01
│                        │      │                  7b08c7f1018b619991aaf6b2299d4beb9da1d3                      
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/releases/
│                        │      │                  tag/sdk/log/v1.47.0                                         
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/releases/
│                        │      │                  tag/sdk/v1.47.0                                             
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/releases/
│                        │      │                  tag/trace/v1.47.0                                           
│                        │      │                  https://github.com/open-telemetry/opentelemetry-go/security/
│                        │      │                  advisories/GHSA-q7gw-24fr-5p69                              
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085            
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-128085            
│                        │      ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T21:55:18.98Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │      │                  ╰ UID : fbd7bb06dab61872 
│                        │      ├ InstalledVersion: v0.63.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e24c322d2e12d59987afd70d77ec014ef98a7b5747d7fd15ee65
│                        │      │                   7e7c5389e8f7 
│                        │      ├ Title           : net/http: golang: golang: Denial of Service via
│                        │      │                   unrestricted DNS label length in Unicode hostname
│                        │      │                   conversion 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ redhat     : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │      │                  ╰ UID : fbd7bb06dab61872 
│                        │      ├ InstalledVersion: v0.63.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:da98fd23b1dfaa11984d699884378e9aabd059558410153c8089
│                        │      │                   ee807378a101 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 2 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047              
│                        │      │                  https://github.com/golang/go/issues/82948                   
│                        │      │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b1390
│                        │      │                  4075ed846bc851f4d%20%28v0.64.0%29                           
│                        │      │                  https://go.dev/cl/862201                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868107                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868481                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868821                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/issue/82948                                  
│                        │      │                                                                              
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI   
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html            
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html       
│                        │      │                                                                              
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047             
│                        │      │                                                                              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                        
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97047             
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:ebbec97e2ca1de2cc68981d9032b80055f2688650d5c592c092e
│                        │      │                   8a33b97950f7 
│                        │      ├ Title           : net/http: golang: golang: Denial of Service via
│                        │      │                   unrestricted DNS label length in Unicode hostname
│                        │      │                   conversion 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ redhat     : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8c0b7b1c523e26299a3b5f09cd25ff184c73ff5168e965f6b1b4
│                        │      │                   bcc8c3f03ca9 
│                        │      ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could ... 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                   
│                        │      │                  ────────
│                        │      │                  CWE-1325
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870223                                 
│                        │      │                  https://go.dev/issue/83243                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:81859e428c7d20db7dad24f57f2e55c7ee8911a8f4de763968e6
│                        │      │                   03bc8618a6a3 
│                        │      ├ Title           : A Content-Disposition header containing a small field
│                        │      │                   and/or file name ... 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-401
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870224                                 
│                        │      │                  https://go.dev/issue/83244                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:bd77583ce857e8b51bfcf9e6a8bfc1c4dc763fd4a227646493c9
│                        │      │                   50802dc07fd6 
│                        │      ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always se ... 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ bitnami    : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870225                                 
│                        │      │                  https://go.dev/cl/871243                                 
│                        │      │                  https://go.dev/issue/83251                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97053 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7049
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:5e7dfe69d1664b19ec81f55de8c3faa4c7778523b6a671d899f2
│                        │      │                   2e31c8291753 
│                        │      ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │      │                   the content  ... 
│                        │      ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │      │                   the content of HTTPS requests sent by a net/http client. If
│                        │      │                    the client is configured to use an https:// proxy, and the
│                        │      │                    client sends an unencrypted HTTP request to some target
│                        │      │                   host via the proxy, the encrypted connection to the proxy
│                        │      │                   was improperly placed in the client connection pool under
│                        │      │                   the address of the target host. A subsequent encrypted
│                        │      │                   HTTPS request to that target would then be sent directly to
│                        │      │                    the proxy. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-923
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ bitnami    : 1 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I
│                        │      │                            │           :N/A:N 
│                        │      │                            ╰ V3Score : 3.7 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/865664                                 
│                        │      │                  https://go.dev/cl/865947                                 
│                        │      │                  https://go.dev/cl/867325                                 
│                        │      │                  https://go.dev/issue/83349                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:1b5d212fbbd7d498fd8aab0215a34d60fbc0881317477c9454fe
│                        │      │                   6f36cc4009a3 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 2 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047              
│                        │      │                  https://github.com/golang/go/issues/82948                   
│                        │      │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b1390
│                        │      │                  4075ed846bc851f4d%20%28v0.64.0%29                           
│                        │      │                  https://go.dev/cl/862201                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868107                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868481                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868821                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/issue/82948                                  
│                        │      │                                                                              
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI   
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html            
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html       
│                        │      │                                                                              
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047             
│                        │      │                                                                              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                        
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97047             
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97054 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-6859
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : f9d23ae3a2c57249 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.11, 1.27.4 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                               │                  │         ecd2c7bdc7f80b09dbb95 
│                               │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                               │                            3b9943dfbf769826fd3ca 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:f82fad8aee2026bfa2af4687868d715300933704e300f65648ae
│                               │                   dd0334a6a7c8 
│                               ├ Title           : net/http: golang: net/http: Denial of Service via race
│                               │                   condition when handling oversized HTTP/1 requests 
│                               ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                               │                   exceeded, "Connection: close" header is automatically set
│                               │                   without synchronization, which might race with another
│                               │                   header being set explicitly in the server handler. As a
│                               │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                               │                   MaxBytesHandler can crash due to runtime panic if its
│                               │                   handler reads the request body concurrently with writing
│                               │                   the response header. 
│                               ├ Severity        : MEDIUM 
│                               ├ CweIDs                  
│                               │                  ───────
│                               │                  CWE-362
│                               │                  CWE-820
│                               ├ VendorSeverity   ╭ alma       : 2 
│                               │                  ├ amazon     : 3 
│                               │                  ├ bitnami    : 2 
│                               │                  ├ oracle-oval: 2 
│                               │                  ├ photon     : 2 
│                               │                  ├ redhat     : 2 
│                               │                  ╰ rocky      : 2 
│                               ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                               │                  │         │           :N/A:H 
│                               │                  │         ╰ V3Score : 5.9 
│                               │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                               │                            │           :N/A:H 
│                               │                            ╰ V3Score : 5.9 
│                               ├ References                                                                    
│                               │                  ─────────────────────────────────────────────────────────────
│                               │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                               │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                               │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                               │                  https://bugzilla.redhat.com/2571442                          
│                               │                  https://bugzilla.redhat.com/2571443                          
│                               │                  https://bugzilla.redhat.com/2571444                          
│                               │                  https://bugzilla.redhat.com/2571445                          
│                               │                  https://bugzilla.redhat.com/2571446                          
│                               │                  https://bugzilla.redhat.com/2571447                          
│                               │                  https://bugzilla.redhat.com/2571448                          
│                               │                  https://bugzilla.redhat.com/2571449                          
│                               │                  https://bugzilla.redhat.com/2571450                          
│                               │                  https://bugzilla.redhat.com/2571451                          
│                               │                  https://bugzilla.redhat.com/2571452                          
│                               │                  https://bugzilla.redhat.com/2571453                          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                               │                  https://creativecommons.org/licenses/by/4.0/                 
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                               │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                               │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                               │                  https://go.dev/cl/862185                                     
│                               │                  https://go.dev/issue/82563                                   
│                               │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                               │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                               │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                               │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                               │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                               │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                               ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                               ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [12] ╭ Target         : usr/share/grafana/data/plugins-bundled/jaeger/gpx_grafana-jaeger-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : d907b091794287f5 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a33e2b695e1a74b00e93fcf2a92ac0b41cf37c77d12ecb34ec7a2
│                        │     │                   b5835db07f4 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : d907b091794287f5 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2e5909e948b9a16c5e0e586ff81f64e1b421f3f2463141b8a09a3
│                        │     │                   e8f9634b90d 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f1bce7629babe35a 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:955bb51dfb7032efbda2f70a1a5d416719cad1363777ea08070f2
│                        │     │                   dcac52222a8 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f1bce7629babe35a 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a497554627687fdad5578ec204f53d5e97e4aa88d112bf1a7c1cd
│                        │     │                   b9a554887ba 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f1bce7629babe35a 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:32f2c1ba0ef65ef63bbcbb9f75be6b68f5d9605d5602a24f09c63
│                        │     │                   f05e9958162 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f1bce7629babe35a 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:473c71921f289aa87aa00dcb9e94b56e365ce6acdc2b0dc8d6aee
│                        │     │                   7d13d45a3d5 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f1bce7629babe35a 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3a281ecbf6b51b65c1ece16874f232d187174b328c78a3cad5e81
│                        │     │                   edd6cdcf5d4 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f1bce7629babe35a 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:06c727d2749ebdbf6643c67ce7d6bbdc1320b2549d88915b4ee37
│                        │     │                   dad0a6c2eee 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : f1bce7629babe35a 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:9dd432a19de7967ef5d850d1505ea168a491fa8b3d7cb2f8870f2
│                              │                   112e4d1c5db 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [13] ╭ Target         : usr/share/grafana/data/plugins-bundled/loki/gpx_grafana-loki-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : 5a8b45448b56cd1f 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f42162f3c3fab7d3247082bccac1fd235c4d566dab99e70d93777
│                        │     │                   7db96da3a5c 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : 5a8b45448b56cd1f 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7e8c6cbe7f141d82b83c0f457b8008d9ab986928927c4fc55ce85
│                        │     │                   74fd344c01b 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0e003c1978537b4 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e123202ef79d1944ce161c8bec385fdf52feed735278130321729
│                        │     │                   44ec9e99247 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0e003c1978537b4 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2fb453be7fda6d1e2f6a614c45557af13c58577a20ea96a37552c
│                        │     │                   8d6de0cc9b7 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0e003c1978537b4 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7cb0b6caf63bf70b1d809c54dbe809347593b034f07c6eca23798
│                        │     │                   16ae61f93ba 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0e003c1978537b4 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6ab9dc72ef302160ee46878ca44ad3672a04e95edf47698cc6471
│                        │     │                   c54c9363494 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0e003c1978537b4 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:af4d5176a4abf271fa7379552ab1cfb444e6c0a111f944acd278e
│                        │     │                   0cf44ce214d 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0e003c1978537b4 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:849eb5ab26300c35cd355f50a1c835589fb7ad1f1c06ad128a14f
│                        │     │                   b8b6f34f4c7 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : f0e003c1978537b4 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:1b94f34ccaab429fc59b5f19a67097ce0854fe493a5bc1e8e640e
│                              │                   58b049b2b28 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [14] ╭ Target         : usr/share/grafana/data/plugins-bundled/mssql/gpx_grafana-mssql-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 301603fd78034626 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b839ea325bae6d17b9d2658d47a0e304939a72ad92f74d8db60a6
│                        │     │                   7f645b21bdb 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 301603fd78034626 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:421485d971e3ef200941c661dbf06c48269ca7e976d3b62f501ba
│                        │     │                   332e79c4a84 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ca9811e69a206d44 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5a17b5f6f9d3364e59670685cc464c1d7f51657545d343ec50152
│                        │     │                   582e3aca65a 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ca9811e69a206d44 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bfd92613c6135fc1aed76de00007dc046634e1d928278beb2da30
│                        │     │                   f6d961bfd9d 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ca9811e69a206d44 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:50589bf14b2a7cbbf6547bf1cdc1144d18597416c45cedb3258d8
│                        │     │                   7b3748f2ba0 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ca9811e69a206d44 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c7dafd07e6e93bafc0993a8453721aea5bdc07524bcafddb6b434
│                        │     │                   90926d340ef 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ca9811e69a206d44 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:30b8068b4de2b31d3ec3618f627418db0d0ab31525c74e396c946
│                        │     │                   04596c4c38d 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ca9811e69a206d44 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:dc2131c2c56245687be15ebd2d3f3640d8edac49472ca9a872e8e
│                        │     │                   29f686b508e 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : ca9811e69a206d44 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:a9d7b2cfc6f9b60a2403560db349c8377fafac996d7bd01a9f587
│                              │                   2d330b98524 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [15] ╭ Target         : usr/share/grafana/data/plugins-bundled/mysql/gpx_grafana-mysql-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 77e48528875a0c86 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0564ac237fc124e875608b9cacfbe11a00667c7169cc2109b0e14
│                        │     │                   8939b507f99 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 77e48528875a0c86 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f607ac2b6d3034a43756e2a2f27eab3ddc1453db78824cf300cde
│                        │     │                   421468cde31 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : b744321f498edb18 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:810ae4d26a9821419998151fd6f7e39e796c751c1daca6519d414
│                        │     │                   09f1ce3fa71 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : b744321f498edb18 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c8df6367a83ed93018f854eb6447a56b828f641ff98451ce56b48
│                        │     │                   da24dbbd28c 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : b744321f498edb18 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:503ec63e88524cfd916d20ab03eb18acf1673f9cdf797eac7c7a4
│                        │     │                   bb7e6ca42bb 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : b744321f498edb18 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:673821f7e849afd365e14b10eac77f5f4b67a57aa457139377de1
│                        │     │                   5f4855b0283 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : b744321f498edb18 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9c430d6139b86f21b53fd8f624d8663b19159b3265d62f4f1a3e2
│                        │     │                   39a68dd3548 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : b744321f498edb18 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:73e52817ca98119ed1c3f9ed785157ea5813232b0c5fb2500911c
│                        │     │                   bb76763bfb3 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : b744321f498edb18 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:3b9870a5277d0ec5eaf611478fa09b75b2c5257a8af776a8d2dc4
│                              │                   b14652129bc 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [16] ╭ Target         : usr/share/grafana/data/plugins-bundled/opentsdb/gpx_grafana-opentsdb-datasource_linux
│      │                  _amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 67eb9aa519357e9d 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:05b345ef58522f9fac56eec558e167c1f5c39fe3450fc04d21c25
│                        │     │                   26a50d67289 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : 67eb9aa519357e9d 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:361104057d2f1f10bc3859ddc5c08c41b093a44d22f0546baf608
│                        │     │                   c1e7ee98f04 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2772e59e1df4ed77fc418bc8b9b7804d2c6c903cb6b532bfea5ff
│                        │     │                   10bee40ee1c 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d591ec4d62811dc1051dc966bcfa94483fc690b4925af5508a722
│                        │     │                   b65b8f3713a 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8617583bc0cc204f6a3ebdb7215a592f82f7218f37b63131c320b
│                        │     │                   887a0213875 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fa502d127df30faa9f5293a51de5bf74b7a049b4db9c2351e622a
│                        │     │                   d031b8f3e21 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e0a52f3ccc9cc9bbc1354b392261e2863cee0bc34c2b5ee9b90c2
│                        │     │                   f5683cba47b 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c8107bf8492bc4e9e5e8d0899f82ee0b2056ed73d2aa5d6ba9c2a
│                        │     │                   882fb54a7d4 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 52c09fc8b7fb6f6f 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:6f1f63ca8f057cd95758ee1c9ed6be65af1bf4b440f4c1f2d4ed9
│                              │                   38175b83555 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [17] ╭ Target         : usr/share/grafana/data/plugins-bundled/prometheus/gpx_grafana-prometheus-datasource_l
│      │                  inux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : 6a4c97126d3804bc 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cf29eaf84675d32d0d0fc545b22e2944a052d1514a82da417f013
│                        │     │                   3e85730b068 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : 6a4c97126d3804bc 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:339d154e6a9ea996643eaca037b65f9eaa43eacd8b43ef089e5ca
│                        │     │                   85981a90ff8 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:72de4238d5ef671412f9b330409e193848cd87b6372e3078992f2
│                        │     │                   93fc9de9471 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:17e283e056ad3011a313d8fa8649489a830f4918878858ece9840
│                        │     │                   2aff2ab290f 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ccde88aba90ed9b4ae4899bed3c2bce431271c61e42d4270ac903
│                        │     │                   b746a84926d 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cb12765fe9ac0a4beb1cc617368569267d819809a57eddb843be3
│                        │     │                   473c8826701 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4239852bcbb95e803754945f397550c6bacc1e583b421924c2c6b
│                        │     │                   aadc823fc80 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5447f3bf732301e55a45fb6c2bfb78dda3756cb27958791ed0478
│                        │     │                   262eeb99d18 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : ce4af04ba0ce8c57 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:8b160db8b81fe2473c2a84ba8319194c1b421521076117bc85b3a
│                              │                   6ad40b260a1 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [18] ╭ Target         : usr/share/grafana/data/plugins-bundled/stackdriver/gpx_grafana_cloudmonitoring_dataso
│      │                  urce_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : b8ea58bac2845964 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f2fe1c508aff87737fd0d0f3d5647854fe5a1b21c175894602c3f
│                        │     │                   8affaf0300a 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                                
│                        │     │                  ────────────────────────
│                        │     │                  https://go.dev/cl/870224
│                        │     ├ PkgID           : golang.org/x/net@v0.63.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.63.0 
│                        │     │                  ╰ UID : b8ea58bac2845964 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3d2592172499fd9a604654b8c59c9c3dae5fb9360b4aac0187c70
│                        │     │                   05454e9ff6e 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:226902eae54d723d2651bab69a6866fc9fb3cf8606df0230833fb
│                        │     │                   411be0b8142 
│                        │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
│                        │     │                    DNS label length in Unicode hostname conversion 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ redhat     : 3 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7037
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cc6a5d3c4f03dc5a972c87302461c62ccb828259e123d476668b3
│                        │     │                   2f1f0c3cc2b 
│                        │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could ... 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                   
│                        │     │                  ────────
│                        │     │                  CWE-1325
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7039
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:64b6c030daf626d8e32d6281aa1a7b8e7c910c95ab9b28a9987ff
│                        │     │                   658a6b9b127 
│                        │     ├ Title           : A Content-Disposition header containing a small field and/or
│                        │     │                    file name ... 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-401
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7038
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:61bc643274c037de7ceb253109e1a1956e117d553c9e8603d99c5
│                        │     │                   58ed8605250 
│                        │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always se ... 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-405
│                        │     ├ VendorSeverity   ╭ bitnami    : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7049
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f5e4e74595ab858529cc38a0133d0ff834fcf6cb278aac5946a02
│                        │     │                   a763274f15c 
│                        │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content  ... 
│                        │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │     │                   the content of HTTPS requests sent by a net/http client. If
│                        │     │                   the client is configured to use an https:// proxy, and the
│                        │     │                   client sends an unencrypted HTTP request to some target host
│                        │     │                    via the proxy, the encrypted connection to the proxy was
│                        │     │                   improperly placed in the client connection pool under the
│                        │     │                   address of the target host. A subsequent encrypted HTTPS
│                        │     │                   request to that target would then be sent directly to the
│                        │     │                   proxy. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-923
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ bitnami    : 1 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
│                        │     │                            │           N/A:N 
│                        │     │                            ╰ V3Score : 3.7 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                        │     │                  │         cd2c7bdc7f80b09dbb95 
│                        │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                        │     │                            b9943dfbf769826fd3ca 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0d9c7940b0f72cb3a6f5ae83ef8fd03953f8211c35e2f7122ff11
│                        │     │                   6b0d368eccb 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ├ azure      : 2 
│                        │     │                  ├ bitnami    : 3 
│                        │     │                  ├ oracle-oval: 3 
│                        │     │                  ╰ ubuntu     : 2 
│                        │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 7.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
│                        │     │                  https://github.com/golang/go/issues/82948                    
│                        │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
│                        │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
│                        │     │                  https://go.dev/cl/862201                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868107                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868481                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/cl/868821                                     
│                        │     │                                                                               
│                        │     │                  https://go.dev/issue/82948                                   
│                        │     │                                                                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
│                        │     │                                                                               
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
│                        │     │                                                                               
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
│                        │     │                                                                               
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : f0c39c3481aefdd7 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
│                              │                  │         cd2c7bdc7f80b09dbb95 
│                              │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
│                              │                            b9943dfbf769826fd3ca 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:05517d5215de817c690fd2ea8fab8f4d5ab0337c3c93af3e596fd
│                              │                   175e39b727e 
│                              ├ Title           : net/http: golang: net/http: Denial of Service via race
│                              │                   condition when handling oversized HTTP/1 requests 
│                              ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                              │                    "Connection: close" header is automatically set without
│                              │                   synchronization, which might race with another header being
│                              │                   set explicitly in the server handler. As a result, an HTTP/1
│                              │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                              │                   crash due to runtime panic if its handler reads the request
│                              │                   body concurrently with writing the response header. 
│                              ├ Severity        : MEDIUM 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-362
│                              │                  CWE-820
│                              ├ VendorSeverity   ╭ alma       : 2 
│                              │                  ├ amazon     : 3 
│                              │                  ├ bitnami    : 2 
│                              │                  ├ oracle-oval: 2 
│                              │                  ├ photon     : 2 
│                              │                  ├ redhat     : 2 
│                              │                  ╰ rocky      : 2 
│                              ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                  │         │           N/A:H 
│                              │                  │         ╰ V3Score : 5.9 
│                              │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                              │                            │           N/A:H 
│                              │                            ╰ V3Score : 5.9 
│                              ├ References                                                                    
│                              │                  ─────────────────────────────────────────────────────────────
│                              │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                              │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                              │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                              │                  https://bugzilla.redhat.com/2571442                          
│                              │                  https://bugzilla.redhat.com/2571443                          
│                              │                  https://bugzilla.redhat.com/2571444                          
│                              │                  https://bugzilla.redhat.com/2571445                          
│                              │                  https://bugzilla.redhat.com/2571446                          
│                              │                  https://bugzilla.redhat.com/2571447                          
│                              │                  https://bugzilla.redhat.com/2571448                          
│                              │                  https://bugzilla.redhat.com/2571449                          
│                              │                  https://bugzilla.redhat.com/2571450                          
│                              │                  https://bugzilla.redhat.com/2571451                          
│                              │                  https://bugzilla.redhat.com/2571452                          
│                              │                  https://bugzilla.redhat.com/2571453                          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                              │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                              │                  https://creativecommons.org/licenses/by/4.0/                 
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                              │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                              │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                              │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                              │                  https://go.dev/cl/862185                                     
│                              │                  https://go.dev/issue/82563                                   
│                              │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                              │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                              │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                              │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                              │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                              │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                              ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                              ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
├ [19] ╭ Target         : usr/share/grafana/data/plugins-bundled/tempo/gpx_grafana-tempo-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-21728 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-p4r4-xvrq-gvmc
│                        │      ├ PkgID           : github.com/grafana/tempo@v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │      ├ PkgName         : github.com/grafana/tempo 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/github.com/grafana/tempo@v1.5.1-0.2026091
│                        │      │                  │       0130453-bcfe9f230c1d 
│                        │      │                  ╰ UID : b493fc88895e335a 
│                        │      ├ InstalledVersion: v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │      ├ FixedVersion    : 2.8.4, 2.9.2, 2.10.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-21728 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:50c489ac934f6ffd01f009f1805eeffccb92753e18efb818f585
│                        │      │                   962ea47f5a76 
│                        │      ├ Title           : grafana/tempo: Tempo: Denial of Service via large queries 
│                        │      ├ Description     : Tempo queries with large limits can cause large memory
│                        │      │                   allocations which can impact the availability of the
│                        │      │                   service, depending on its deployment strategy.
│                        │      │                   
│                        │      │                   Mitigation can be done by setting max_result_limit in the
│                        │      │                   search config, e.g. to 262144 (2^18). Alternatively,
│                        │      │                   automatically restart the service. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-400
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ ghsa  : 3 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                  │        │           N/A:H 
│                        │      │                  │        ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References       ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      │                  ...
│                        │      ├ PublishedDate   : 2026-04-24T09:16:03.71Z 
│                        │      ╰ LastModifiedDate: 2026-10-26T21:10:00.17Z 
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-28377 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-ffqx-q65f-36jf
│                        │      ├ PkgID           : github.com/grafana/tempo@v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │      ├ PkgName         : github.com/grafana/tempo 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/github.com/grafana/tempo@v1.5.1-0.2026091
│                        │      │                  │       0130453-bcfe9f230c1d 
│                        │      │                  ╰ UID : b493fc88895e335a 
│                        │      ├ InstalledVersion: v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │      ├ FixedVersion    : 2.10.3 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-28377 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:99e49219ccdeaebd65918e06937b6529418ec9e519cbdd6a136a
│                        │      │                   c271276e4956 
│                        │      ├ Title           : Grafana Tempo: Grafana Tempo: Information disclosure of S3
│                        │      │                   encryption key via status config endpoint 
│                        │      ├ Description     : A vulnerability in Grafana Tempo exposes the S3 SSE-C
│                        │      │                   encryption key in plaintext through the /status/config
│                        │      │                   endpoint, potentially allowing unauthorized users to obtain
│                        │      │                    the key used to encrypt trace data stored in S3.
│                        │      │                   
│                        │      │                   Thanks to william_goodfellow for reporting this
│                        │      │                   vulnerability. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-326
│                        │      ├ VendorSeverity   ╭ ghsa  : 3 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:
│                        │      │                  │        │           N/A:N 
│                        │      │                  │        ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:
│                        │      │                           │           N/A:N 
│                        │      │                           ╰ V3Score : 6.5 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-28377       
│                        │      │                  https://github.com/advisories/GHSA-ffqx-q65f-36jf           
│                        │      │                  https://github.com/grafana/tempo                            
│                        │      │                  https://github.com/grafana/tempo/blob/4dc3e5b0d3463a0b67498b
│                        │      │                  662b85a148698b4afd/CHANGELOG.md?plain=1#L135                
│                        │      │                  https://github.com/grafana/tempo/commit/bb8ca663db34a0980c97
│                        │      │                  58b40d918fda3b4dbec3                                        
│                        │      │                  https://grafana.com/security/security-advisories/cve-2026-28
│                        │      │                  377                                                         
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-28377             
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-28377             
│                        │      ├ PublishedDate   : 2026-03-26T22:16:28.46Z 
│                        │      ╰ LastModifiedDate: 2026-06-17T13:20:14.76Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │      │                  ╰ UID : 15d5127eecc77688 
│                        │      ├ InstalledVersion: v0.62.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d0c249409ecb76c93020f959a5af92cbc956d4df893f177714fd
│                        │      │                   aa2e4b692f2d 
│                        │      ├ Title           : net/http: golang: golang: Denial of Service via
│                        │      │                   unrestricted DNS label length in Unicode hostname
│                        │      │                   conversion 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ redhat     : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │      │                  ╰ UID : 15d5127eecc77688 
│                        │      ├ InstalledVersion: v0.62.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:fbb6cb9456c2870034d19b1d2cfbc6b3261a7800c44a8d09b857
│                        │      │                   3f17600d9de5 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 2 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047              
│                        │      │                  https://github.com/golang/go/issues/82948                   
│                        │      │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b1390
│                        │      │                  4075ed846bc851f4d%20%28v0.64.0%29                           
│                        │      │                  https://go.dev/cl/862201                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868107                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868481                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868821                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/issue/82948                                  
│                        │      │                                                                              
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI   
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html            
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html       
│                        │      │                                                                              
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047             
│                        │      │                                                                              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                        
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97047             
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:940da96e810a36d67ff4dcede82e87122005f2ef2aaab21152f8
│                        │      │                   44ed9cfbd00e 
│                        │      ├ Title           : net/http: golang: golang: Denial of Service via
│                        │      │                   unrestricted DNS label length in Unicode hostname
│                        │      │                   conversion 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ redhat     : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97044    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d70d2ca2f2feecbef9533c70b0e89f5a218b3e1c208c6cdb12cb
│                        │      │                   cc31bdfe9c35 
│                        │      ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could ... 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                   
│                        │      │                  ────────
│                        │      │                  CWE-1325
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870223                                 
│                        │      │                  https://go.dev/issue/83243                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  CWE-1325    
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a6411e9c50ecca4a827b78847670fd5f7efe33c2b69805da4a48
│                        │      │                   fa3a0d1589f2 
│                        │      ├ Title           : A Content-Disposition header containing a small field
│                        │      │                   and/or file name ... 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-401
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870224                                 
│                        │      │                  https://go.dev/issue/83244                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:f613d07fba832e1e3be0786ebad5b902fcbcb06bde58dca82152
│                        │      │                   db1aa4cb38d3 
│                        │      ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always se ... 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ bitnami    : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870225                                 
│                        │      │                  https://go.dev/cl/871243                                 
│                        │      │                  https://go.dev/issue/83251                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97053 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7049
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d58084f9dc0955351c2d6475b6be9ec02e68e89a703382dcfdfe
│                        │      │                   274b7ef80dcb 
│                        │      ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                        │      │                   the content  ... 
│                        │      ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                        │      │                   the content of HTTPS requests sent by a net/http client. If
│                        │      │                    the client is configured to use an https:// proxy, and the
│                        │      │                    client sends an unencrypted HTTP request to some target
│                        │      │                   host via the proxy, the encrypted connection to the proxy
│                        │      │                   was improperly placed in the client connection pool under
│                        │      │                   the address of the target host. A subsequent encrypted
│                        │      │                   HTTPS request to that target would then be sent directly to
│                        │      │                    the proxy. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-923
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ bitnami    : 1 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I
│                        │      │                            │           :N/A:N 
│                        │      │                            ╰ V3Score : 3.7 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/865664                                 
│                        │      │                  https://go.dev/cl/865947                                 
│                        │      │                  https://go.dev/cl/867325                                 
│                        │      │                  https://go.dev/issue/83349                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                        │      │                  │         ecd2c7bdc7f80b09dbb95 
│                        │      │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                        │      │                            3b9943dfbf769826fd3ca 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:df6f8d64714c62fa7da63189945feae6bfd8b6958160134fa19f
│                        │      │                   2a873b615f4e 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ├ azure      : 2 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                   
│                        │      │                  ────────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047              
│                        │      │                  https://github.com/golang/go/issues/82948                   
│                        │      │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b1390
│                        │      │                  4075ed846bc851f4d%20%28v0.64.0%29                           
│                        │      │                  https://go.dev/cl/862201                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868107                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868481                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/cl/868821                                    
│                        │      │                                                                              
│                        │      │                  https://go.dev/issue/82948                                  
│                        │      │                                                                              
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI   
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html            
│                        │      │                                                                              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-121178.html       
│                        │      │                                                                              
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047             
│                        │      │                                                                              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                        
│                        │      │                                                                              
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97047             
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97054 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-6859
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 227ea72f486f7562 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.11, 1.27.4 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6
│                               │                  │         ecd2c7bdc7f80b09dbb95 
│                               │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c
│                               │                            3b9943dfbf769826fd3ca 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:79e6ae38b813366167e3538dd7dcf39236671289214e1dbac66f
│                               │                   c9f00ef7496a 
│                               ├ Title           : net/http: golang: net/http: Denial of Service via race
│                               │                   condition when handling oversized HTTP/1 requests 
│                               ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                               │                   exceeded, "Connection: close" header is automatically set
│                               │                   without synchronization, which might race with another
│                               │                   header being set explicitly in the server handler. As a
│                               │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                               │                   MaxBytesHandler can crash due to runtime panic if its
│                               │                   handler reads the request body concurrently with writing
│                               │                   the response header. 
│                               ├ Severity        : MEDIUM 
│                               ├ CweIDs                  
│                               │                  ───────
│                               │                  CWE-362
│                               │                  CWE-820
│                               ├ VendorSeverity   ╭ alma       : 2 
│                               │                  ├ amazon     : 3 
│                               │                  ├ bitnami    : 2 
│                               │                  ├ oracle-oval: 2 
│                               │                  ├ photon     : 2 
│                               │                  ├ redhat     : 2 
│                               │                  ╰ rocky      : 2 
│                               ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                               │                  │         │           :N/A:H 
│                               │                  │         ╰ V3Score : 5.9 
│                               │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                               │                            │           :N/A:H 
│                               │                            ╰ V3Score : 5.9 
│                               ├ References                                                                    
│                               │                  ─────────────────────────────────────────────────────────────
│                               │                  https://access.redhat.com/errata/RHSA-2026:102586            
│                               │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                               │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                               │                  https://bugzilla.redhat.com/2571442                          
│                               │                  https://bugzilla.redhat.com/2571443                          
│                               │                  https://bugzilla.redhat.com/2571444                          
│                               │                  https://bugzilla.redhat.com/2571445                          
│                               │                  https://bugzilla.redhat.com/2571446                          
│                               │                  https://bugzilla.redhat.com/2571447                          
│                               │                  https://bugzilla.redhat.com/2571448                          
│                               │                  https://bugzilla.redhat.com/2571449                          
│                               │                  https://bugzilla.redhat.com/2571450                          
│                               │                  https://bugzilla.redhat.com/2571451                          
│                               │                  https://bugzilla.redhat.com/2571452                          
│                               │                  https://bugzilla.redhat.com/2571453                          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                               │                  https://creativecommons.org/licenses/by/4.0/                 
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                               │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                               │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                               │                  https://go.dev/cl/862185                                     
│                               │                  https://go.dev/issue/82563                                   
│                               │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                               │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                               │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                               │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                               │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                               │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                               ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                               ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
╰ [20] ╭ Target         : usr/share/grafana/data/plugins-bundled/zipkin/gpx_grafana-zipkin-datasource_linux_amd64 
       ├ Class          : lang-pkgs 
       ├ Type           : gobinary 
       ├ Packages        
       ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-97044 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7051
                         │     ├ PkgID           : golang.org/x/net@v0.62.0 
                         │     ├ PkgName         : golang.org/x/net 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
                         │     │                  ╰ UID : b671df23efe74060 
                         │     ├ InstalledVersion: v0.62.0 
                         │     ├ FixedVersion    : 0.64.0 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:493a9dc96a89c9b71a054cec9e17e27af44a0be0a85640d2d7755
                         │     │                   85679cf0877 
                         │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
                         │     │                    DNS label length in Unicode hostname conversion 
                         │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
                         │     │                   maximum size of DNS labels, resulting in potential excessive
                         │     │                    CPU consumption while processing a long, invalid hostname.
                         │     │                   IDNA processing now checks the length of labels for validity
                         │     │                    before conversion. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-770
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ azure      : 3 
                         │     │                  ├ bitnami    : 3 
                         │     │                  ├ oracle-oval: 3 
                         │     │                  ╰ redhat     : 3 
                         │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                  │         │           N/A:H 
                         │     │                  │         ╰ V3Score : 7.5 
                         │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 7.5 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
                         │     │                  https://go.dev/cl/851666                                 
                         │     │                  https://go.dev/cl/851765                                 
                         │     │                  https://go.dev/cl/868821                                 
                         │     │                  https://go.dev/cl/868822                                 
                         │     │                  https://go.dev/issue/82374                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
                         │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [1] ╭ VulnerabilityID : CVE-2026-97047 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7052
                         │     ├ PkgID           : golang.org/x/net@v0.62.0 
                         │     ├ PkgName         : golang.org/x/net 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
                         │     │                  ╰ UID : b671df23efe74060 
                         │     ├ InstalledVersion: v0.62.0 
                         │     ├ FixedVersion    : 0.64.0 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:1867e60c4cda3fc4e0758b93152e9bd507e5eb32e661771339ecf
                         │     │                   0bcafc89c3d 
                         │     ├ Title           : A malicious backend returning a very large number of
                         │     │                   trailers could ca ... 
                         │     ├ Description     : A malicious backend returning a very large number of
                         │     │                   trailers could cause excessive consumption in ReverseProxy,
                         │     │                   due to inefficient trailer deduplication in the net/http
                         │     │                   server. The server now handles deduplication of large
                         │     │                   numbers of trailers more efficiently. 
                         │     ├ Severity        : MEDIUM 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-407
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ azure      : 2 
                         │     │                  ├ bitnami    : 3 
                         │     │                  ├ oracle-oval: 3 
                         │     │                  ╰ ubuntu     : 2 
                         │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 7.5 
                         │     ├ References                                                                    
                         │     │                  ─────────────────────────────────────────────────────────────
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
                         │     │                  https://github.com/golang/go/issues/82948                    
                         │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
                         │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
                         │     │                  https://go.dev/cl/862201                                     
                         │     │                                                                               
                         │     │                  https://go.dev/cl/868107                                     
                         │     │                                                                               
                         │     │                  https://go.dev/cl/868481                                     
                         │     │                                                                               
                         │     │                  https://go.dev/cl/868821                                     
                         │     │                                                                               
                         │     │                  https://go.dev/issue/82948                                   
                         │     │                                                                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
                         │     │                                                                               
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
                         │     │                                                                               
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
                         │     │                                                                               
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
                         │     │                                                                               
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
                         │     │                                                                               
                         │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7051
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.26.12, 1.27.5 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:fbe17c0387fbf536f023d79ff0ae6428a70e9b88b5e43cffa6134
                         │     │                   2598242acb5 
                         │     ├ Title           : net/http: golang: golang: Denial of Service via unrestricted
                         │     │                    DNS label length in Unicode hostname conversion 
                         │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
                         │     │                   maximum size of DNS labels, resulting in potential excessive
                         │     │                    CPU consumption while processing a long, invalid hostname.
                         │     │                   IDNA processing now checks the length of labels for validity
                         │     │                    before conversion. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-770
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ azure      : 3 
                         │     │                  ├ bitnami    : 3 
                         │     │                  ├ oracle-oval: 3 
                         │     │                  ╰ redhat     : 3 
                         │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                  │         │           N/A:H 
                         │     │                  │         ╰ V3Score : 7.5 
                         │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 7.5 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://access.redhat.com/security/cve/CVE-2026-97044    
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
                         │     │                  https://go.dev/cl/851666                                 
                         │     │                  https://go.dev/cl/851765                                 
                         │     │                  https://go.dev/cl/868821                                 
                         │     │                  https://go.dev/cl/868822                                 
                         │     │                  https://go.dev/issue/82374                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
                         │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97044          
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [3] ╭ VulnerabilityID : CVE-2026-97048 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7037
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.26.12, 1.27.5 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:a6800885fef19ca77647f875bc75261bf03a5c376b2e18b2a1ffb
                         │     │                   4c6715abc2b 
                         │     ├ Title           : A maliciously-crafted Content-Type or Content-Disposition
                         │     │                   header could ... 
                         │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
                         │     │                   header could cause excessive allocations in parsing, by
                         │     │                   including large numbers of unused RFC 2231 continuation
                         │     │                   parameters. This affects net/http.Request form parsing,
                         │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
                         │     │                   m 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                   
                         │     │                  ────────
                         │     │                  CWE-407 
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ bitnami    : 3 
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 7.5 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/870223                                 
                         │     │                  https://go.dev/issue/83243                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97048          
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [4] ╭ VulnerabilityID : CVE-2026-97049 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7039
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.26.12, 1.27.5 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:65df6a87e7ef9e97a61fa4ca0725ddfcf8418e2460968428ca963
                         │     │                   159ed5911da 
                         │     ├ Title           : A Content-Disposition header containing a small field and/or
                         │     │                    file name ... 
                         │     ├ Description     : A Content-Disposition header containing a small field and/or
                         │     │                    file name in a long header value (filled with spaces or
                         │     │                   other parameters) pinned the entire header in memory while
                         │     │                   only counting the field and file name against parsing
                         │     │                   limits. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-401
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ bitnami    : 2 
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 5.9 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/870224                                 
                         │     │                  https://go.dev/issue/83244                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97049          
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [5] ╭ VulnerabilityID : CVE-2026-97050 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7038
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.27.5 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:b98516923cfc46a2090ad72a776efc8c5cff00c970d593a0a818a
                         │     │                   8fb43580bfb 
                         │     ├ Title           : When using the ReportErrorsWithLegacySemantics(true) option
                         │     │                   (always se ... 
                         │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
                         │     │                   (always set by encoding/json, off by default in
                         │     │                   encoding/json/v2), a malicious input could cause decoding to
                         │     │                    construct a large number of error values, leading to CPU
                         │     │                   and/or memory consumption disproportionate to the input
                         │     │                   size. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-405
                         │     ├ VendorSeverity   ╭ bitnami    : 3 
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 7.5 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/870225                                 
                         │     │                  https://go.dev/cl/871243                                 
                         │     │                  https://go.dev/issue/83251                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121666.html    
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97050          
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [6] ╭ VulnerabilityID : CVE-2026-97053 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7049
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.26.12, 1.27.5 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:b1ce6f3af3c2e1b15fbd915bc3cb2a301ce384ea41d0be928c30c
                         │     │                   f167b9133b6 
                         │     ├ Title           : Under certain circumstances, an HTTPS proxy could observe
                         │     │                   the content  ... 
                         │     ├ Description     : Under certain circumstances, an HTTPS proxy could observe
                         │     │                   the content of HTTPS requests sent by a net/http client. If
                         │     │                   the client is configured to use an https:// proxy, and the
                         │     │                   client sends an unencrypted HTTP request to some target host
                         │     │                    via the proxy, the encrypted connection to the proxy was
                         │     │                   improperly placed in the client connection pool under the
                         │     │                   address of the target host. A subsequent encrypted HTTPS
                         │     │                   request to that target would then be sent directly to the
                         │     │                   proxy. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-923
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ bitnami    : 1 
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:
                         │     │                            │           N/A:N 
                         │     │                            ╰ V3Score : 3.7 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/865664                                 
                         │     │                  https://go.dev/cl/865947                                 
                         │     │                  https://go.dev/cl/867325                                 
                         │     │                  https://go.dev/issue/83349                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html    
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97053          
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ├ [7] ╭ VulnerabilityID : CVE-2026-97047 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-7052
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.26.12, 1.27.5 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                         │     │                  │         cd2c7bdc7f80b09dbb95 
                         │     │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                         │     │                            b9943dfbf769826fd3ca 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:df29e072b732a5b6f3013063b596cae1d964f90b11270545fe83d
                         │     │                   fcf8dc74cc2 
                         │     ├ Title           : A malicious backend returning a very large number of
                         │     │                   trailers could ca ... 
                         │     ├ Description     : A malicious backend returning a very large number of
                         │     │                   trailers could cause excessive consumption in ReverseProxy,
                         │     │                   due to inefficient trailer deduplication in the net/http
                         │     │                   server. The server now handles deduplication of large
                         │     │                   numbers of trailers more efficiently. 
                         │     ├ Severity        : MEDIUM 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-407
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ├ azure      : 2 
                         │     │                  ├ bitnami    : 3 
                         │     │                  ├ oracle-oval: 3 
                         │     │                  ╰ ubuntu     : 2 
                         │     ├ CVSS             ─ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 7.5 
                         │     ├ References                                                                    
                         │     │                  ─────────────────────────────────────────────────────────────
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97047               
                         │     │                  https://github.com/golang/go/issues/82948                    
                         │     │                  https://github.com/golang/net/commit/b0d03812f6bfadbe84b13904
                         │     │                  075ed846bc851f4d%20%28v0.64.0%29                             
                         │     │                  https://go.dev/cl/862201                                     
                         │     │                                                                               
                         │     │                  https://go.dev/cl/868107                                     
                         │     │                                                                               
                         │     │                  https://go.dev/cl/868481                                     
                         │     │                                                                               
                         │     │                  https://go.dev/cl/868821                                     
                         │     │                                                                               
                         │     │                  https://go.dev/issue/82948                                   
                         │     │                                                                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
                         │     │                                                                               
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html             
                         │     │                                                                               
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-121178.html        
                         │     │                                                                               
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97047              
                         │     │                                                                               
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7052                         
                         │     │                                                                               
                         │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97047              
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
                         │     ╰ LastModifiedDate: 2026-12-18T23:23:48.647Z 
                         ╰ [8] ╭ VulnerabilityID : CVE-2026-97054 
                               ├ VendorIDs                    
                               │                  ────────────
                               │                  GO-2026-6859
                               ├ PkgID           : stdlib@v1.27.3 
                               ├ PkgName         : stdlib 
                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                               │                  ╰ UID : 7182452de0c4fa6 
                               ├ InstalledVersion: v1.27.3 
                               ├ FixedVersion    : 1.26.11, 1.27.4 
                               ├ Status          : fixed 
                               ├ Layer            ╭ Digest: sha256:5046795122176fedfd9a587597b9177acd1f7a0e1b6e
                               │                  │         cd2c7bdc7f80b09dbb95 
                               │                  ╰ DiffID: sha256:8abdcc45293b79d852c017b38529e7c71f41980db4c3
                               │                            b9943dfbf769826fd3ca 
                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
                               ├ DataSource       ╭ ID  : govulndb 
                               │                  ├ Name: The Go Vulnerability Database 
                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
                               ├ Fingerprint     : sha256:2ace9caa0eb8700502a910629622a504f8a8626e96c33d03898a7
                               │                   cad6fab30be 
                               ├ Title           : net/http: golang: net/http: Denial of Service via race
                               │                   condition when handling oversized HTTP/1 requests 
                               ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
                               │                    "Connection: close" header is automatically set without
                               │                   synchronization, which might race with another header being
                               │                   set explicitly in the server handler. As a result, an HTTP/1
                               │                    server that utilizes MaxBytesReader or MaxBytesHandler can
                               │                   crash due to runtime panic if its handler reads the request
                               │                   body concurrently with writing the response header. 
                               ├ Severity        : MEDIUM 
                               ├ CweIDs                  
                               │                  ───────
                               │                  CWE-362
                               │                  CWE-820
                               ├ VendorSeverity   ╭ alma       : 2 
                               │                  ├ amazon     : 3 
                               │                  ├ bitnami    : 2 
                               │                  ├ oracle-oval: 2 
                               │                  ├ photon     : 2 
                               │                  ├ redhat     : 2 
                               │                  ╰ rocky      : 2 
                               ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
                               │                  │         │           N/A:H 
                               │                  │         ╰ V3Score : 5.9 
                               │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
                               │                            │           N/A:H 
                               │                            ╰ V3Score : 5.9 
                               ├ References                                                                    
                               │                  ─────────────────────────────────────────────────────────────
                               │                  https://access.redhat.com/errata/RHSA-2026:102586            
                               │                  https://access.redhat.com/errata/RHSA-2026:102587            
                               │                  https://access.redhat.com/security/cve/CVE-2026-97054        
                               │                  https://bugzilla.redhat.com/2571442                          
                               │                  https://bugzilla.redhat.com/2571443                          
                               │                  https://bugzilla.redhat.com/2571444                          
                               │                  https://bugzilla.redhat.com/2571445                          
                               │                  https://bugzilla.redhat.com/2571446                          
                               │                  https://bugzilla.redhat.com/2571447                          
                               │                  https://bugzilla.redhat.com/2571448                          
                               │                  https://bugzilla.redhat.com/2571449                          
                               │                  https://bugzilla.redhat.com/2571450                          
                               │                  https://bugzilla.redhat.com/2571451                          
                               │                  https://bugzilla.redhat.com/2571452                          
                               │                  https://bugzilla.redhat.com/2571453                          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
                               │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
                               │                  https://creativecommons.org/licenses/by/4.0/                 
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
                               │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
                               │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
                               │                  https://errata.rockylinux.org/RLSA-2026:102587               
                               │                  https://go.dev/cl/862185                                     
                               │                  https://go.dev/issue/82563                                   
                               │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
                               │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
                               │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
                               │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
                               │                  https://pkg.go.dev/vuln/GO-2026-6859                         
                               │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
                               ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
                               ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
```
