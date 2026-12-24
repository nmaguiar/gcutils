```yaml
╭ [0]  ╭ Target: nmaguiar/gcutils:build (alpine 3.25.0) 
│      ├ Class : os-pkgs 
│      ╰ Type  : alpine 
├ [1]  ╭ Target         : Java 
│      ├ Class          : lang-pkgs 
│      ├ Type           : jar 
│      ├ Packages        
│      ╰ Vulnerabilities ─ [0] ╭ VulnerabilityID : CVE-2026-142242 
│                              ├ VendorIDs                           
│                              │                  ───────────────────
│                              │                  GO-2026-7051       
│                              ├ PkgName         : io.jsonwebtoken:jjwt-impl 
│                              ├ PkgPath         : openaf/openaf.jar 
│                              ├ PkgIdentifier    ╭ PURL: pkg:maven/io.jsonwebtoken/jjwt-impl@0.13.0 
│                              │                  ╰ UID : fb75cc968ac3dc0d 
│                              ├ InstalledVersion: 0.13.0 
│                              ├ Status          : affected 
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ SeveritySource  : ghsa 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-142242 
│                              ├ DataSource       ╭ ID  : ghsa 
│                              │                  ├ Name: GitHub Security Advisory Maven 
│                              │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                              │                          cosystem%3Amaven 
│                              ├ Fingerprint     : sha256:5a42dbb5b7cafc867273c1ff1a619657502b13f5cff6c42e023db
│                              │                   ea85bf1defd 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ff12501392ceb339e902c422e2cb06b4b3fd7325cbc9ffa3966d9
│                        │     │                   a9afcc768f6 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:77e0392191a0ac30bc5a228f7a7fa25492c4209b57619f1fe7730
│                        │     │                   7b72d9b358d 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                                                           
│                        │     │                  ────────────────────────────────────────────────
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-128085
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9b21479ee0549bb5c8fa95c5fb32ba30218fcb0c0a2f4a6adfeca
│                        │     │                   0cffb619e5f 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4d73a23147741eeadd0b9e62610340cd458be6f6786d806bdcde5
│                        │     │                   bff216b9e83 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1b14f67389e267c0785954c685e8827b6405a6f46f56dc90528f9
│                        │     │                   4b87415b40d 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:03a8e5b58b618f1dbd17eaceb4f3af34cbd68e32aa9b9bb0af7e9
│                        │     │                   a8b0a10e15a 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ec6d1ce86dcae38392d7bb56854b76a6c87c4fbb89981efa85c6b
│                        │     │                   550554a021f 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:46481cc8bed002eacfaf1f09711f0ec8d995782c37d75d1014aca
│                              │                   8d553f12467 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7a0b2a0c774b08b189e329868dd33c3e3ee40f0ad101d2ff862ae
│                        │     │                   2e1e2fb60f8 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f4e7e5ffce4beeea20e126ca02c58b7c3f6437c378613cbfa3b72
│                        │     │                   d14b9429bcf 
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
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f93ce5659612383bc01041b1c09c6f53fe1be6368850f946444cd
│                        │     │                   74728ad5048 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fc6f951c1efb95acaac1045eca9e1fce3ecf404e66f0bf24064b6
│                        │     │                   8dd114516a5 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d94010029a2d6c8ef8df93048f87cd7cfe808d03d30b7735772cd
│                        │     │                   1000ac42af7 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:05bb0735658a2c78866a14b047bd059e61e49497675dad6be758d
│                        │     │                   3e3db97801c 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:80ec9db36e1b313c353dae6df00e0d57308c59fb76d8878126380
│                        │     │                   999cd46af8e 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:31e8248c8f389ff272c3ac138d024cacf8e0da2f719162558f8b5
│                              │                   0a84a650e85 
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
├ [5]  ╭ Target         : usr/share/grafana/bin/grafana 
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
│                        │     │                  ╰ UID : fc2188e36b379d8a 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ec5fce6279c0b24f2136362a27e2e18791d1a753f86c763e1bfc8
│                        │     │                   2dd746550bb 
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
│                        │     │                  ╰ UID : fc2188e36b379d8a 
│                        │     ├ InstalledVersion: v0.63.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fd3d839f89f61970ffc17bab273000adbe07914bd40274fe5d2f8
│                        │     │                   2b523848252 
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
│                        │     │                  ╰ UID : b54fb7aef4f36323 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e8b2eccad5e4b5e3f0b6b0ec1712793d5921250042fec57e2c218
│                        │     │                   b4c517ec3fc 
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
│                        │     │                  https://go.dev/cl/867325                                 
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
│                        │     │                  ╰ UID : b54fb7aef4f36323 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2b793adf0aafd251cf9dfa3ecdbb9eddc2807f07348235978b4f4
│                        │     │                   c9fa113a74c 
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
│                        │     │                  ╰ UID : b54fb7aef4f36323 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4450807cdcf5f2b966f7c508f8900291a62259b0b240ded4c2529
│                        │     │                   e5d6c31ceb0 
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
│                        │     │                  ╰ UID : b54fb7aef4f36323 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8e2dc01cb9200ca1eb43f977231f9cc567c74fcc48b088fd64934
│                        │     │                   f20e9f77b6d 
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
│                        │     │                  ╰ UID : b54fb7aef4f36323 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:dcd6ad651e2690896228686afd8de4889cf07e3086f5798ba6dd7
│                        │     │                   55b0926206b 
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
│                              │                  ╰ UID : b54fb7aef4f36323 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:e7245c401dea8882029eb87843e95749c6a73f3f37af5cbb98d9c
│                              │                   418b3e3662d 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9d920600a3ef4f0b64c5f9549aa9d3130bf2846aaa5e1dd02aff8
│                        │     │                   e4ec2a2b389 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6ef2a17a6d59e8acc7223beb864c7dd99cb01f9b01fa4bdbf7543
│                        │     │                   bc2732e2da6 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c83a592066edc240f54baf26ab6c8f2a72fffdeff654a38591f32
│                        │     │                   0356ceb90fc 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3b51b91a60ebd2b61b9d936281f26bc055fc7e96c6aeaf07e3ab1
│                        │     │                   c293e819eb3 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6447e5a1860ee3e41922f428e26584026a5a2a196190f4e8afb6e
│                        │     │                   68922daf533 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5103ab664f7ae5ae0a46062bc68cc539fbe1321565c6877552296
│                        │     │                   4ffb2599395 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5a7f6fb37445265e9de76e7c9d363fcb03f547623d32e6e2b4f68
│                        │     │                   719c8f582f9 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8a64b5334b6e86db6792762d974e8d547a2c2fdb0f0ebab76d6dc
│                        │     │                   08138a85540 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:ebd9160995c30bf32a5872397f37b1405789cff5a18b00c1b6773
│                              │                   474a5b76473 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
├ [7]  ╭ Target         : usr/share/grafana/data/plugins-bundled/elasticsearch/gpx_grafana_elasticsearch_dataso
│      │                  urce_linux_amd64 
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
│                        │     │                  ╰ UID : 18a2f3ac1f9c0eea 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6e26935cea80ae2a8160c051f3ca91a284ca503f9ffbda384a59c
│                        │     │                   19c90ce6f30 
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
│                        │     │                  ╰ UID : 18a2f3ac1f9c0eea 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7709ff8814778b35da73003ecb79cadee54306d250ac92f576901
│                        │     │                   ec2228319de 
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
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:347ad67355c0e1d6e2b2ad6c724256ca5d1f329d57b84598da356
│                        │     │                   e0369772b60 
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
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:02bdd0b2a584dc6cfdfdc14b3ca605213f756a3c2ddf8ad048d54
│                        │     │                   cad00b512cb 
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
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8b3dbe152850dc034fad376bbdc250f7a66b4003320f97fb42c9f
│                        │     │                   c7a31145cdd 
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
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:044f9c38b725d0b9e63af5c98d5d3e0e0bea129cf13e6f9821d63
│                        │     │                   9f36fd64f3d 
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
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:62b853d51426e737855b9e150d0afed781950b2d8fa5404dbe7ac
│                        │     │                   b274ccae91e 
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
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:298a346d20256060650e23d67ea071863ff639f65fe75262d864a
│                        │     │                   e84b9f17e71 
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
│                              │                  ╰ UID : 42c697bd1adfd28c 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:99cca20c7656980d2cc7535d108c1e0dcb67de769380fae8dad03
│                              │                   fd0c6e5ce14 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
├ [8]  ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-azure-monitor-datasource/gpx_grafana-a
│      │                  zure-monitor-datasource_linux_amd64 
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
│                        │     │                  ╰ UID : f3d2e3af6b89a0f8 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:55c70ca6b05e89e3b9753c5b566d50fb0252d8fc7fcc13c13ccb0
│                        │     │                   0d4928a25bc 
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
│                        │     │                  ╰ UID : f3d2e3af6b89a0f8 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:34c3b154c7e9eeb35e39f1e169541f5d06266f3edfe77036e63af
│                        │     │                   2430d7057b9 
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
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0568b294870fb2a3bd14bbb70200c2ec17acfff00fbce995c412b
│                        │     │                   df40a9c25a8 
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
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cbc84e3732ff6724cca9ced420aa1461b5db2d4ec449aea2927f5
│                        │     │                   e4ab9074dfe 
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
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:cce91607fe83c8dfee7d7470026d9cacdf7af22c6b5a6c61d6d2d
│                        │     │                   ec4076d056f 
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
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3df6874f97013041ff1a9d9d6cc18806f6124c54befbc68c2d72c
│                        │     │                   0393d88b933 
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
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:143d817b896b54c34c1840695f1ec7f66efc310b01852161e2028
│                        │     │                   593306edd93 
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
│                              │                  ╰ UID : e49cd6d72da35608 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:c08b2c37ad5fbdc374e34fcf08be461df1adfba8dd6cd9a4be982
│                              │                   0b9fd009cca 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f49d711e6cbe3fed4c12876dda172497b054584633acf9ff677a7
│                        │     │                   baf2c36a925 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:83f31963242f087c66f722e13bdc0c906a132e83489716702a6bf
│                        │     │                   482cfd526a8 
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
│                        │     │                  ╰ UID : 78ff9acc83d4ee90 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:144533d1e19dc38dcc0aa806fb300e21e51acb00d3b136129b780
│                        │     │                   10fcac74171 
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
│                        │     │                  ╰ UID : 78ff9acc83d4ee90 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:446c4233f031ca467a75d21756048a24b6b6784b1c92fcdca9877
│                        │     │                   84b25a00a08 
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
│                        │     │                  ╰ UID : 78ff9acc83d4ee90 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d9253430aefb31bacf8fdbe9fcc01f1ebce7795b9f7524efb22f5
│                        │     │                   4a4aa1ebf03 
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
│                        │     │                  ╰ UID : 78ff9acc83d4ee90 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:181b1d1bb55cc3c6235e630b9c166685f5ccc842fd428c5d30317
│                        │     │                   39b21e3cc43 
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
│                        │     │                  ╰ UID : 78ff9acc83d4ee90 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bd2168b1e4db4c6f1d54010394b94868e1509fd95ecb351b41196
│                        │     │                   a6fc0ca870e 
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
│                        │     │                  ╰ UID : 78ff9acc83d4ee90 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:504f62f0063b636961f066db97a452e0fb325f103611df7579e87
│                        │     │                   0171823ccb6 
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
│                              │                  ╰ UID : 78ff9acc83d4ee90 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:ddd7a19b348db3243a6bab4c31b8d3b5bc780dfcc164a4811e493
│                              │                   96197e82f13 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:95b4fb83bbdec5320766a426f043bd786cb4d333a872dc1e00e08
│                        │     │                   89998097d58 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2461e2b30af6dfb3f578fbdb75d6ab4263c8fd6bf2346abf6ad19
│                        │     │                   d88250d7557 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d2621b9c5ac7eb662e2cfee6904f6b0e325aa30d21df79e0cd8a5
│                        │     │                   27ed24bdb66 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:44ad6a057de201180c228f116fca2e6c0842ead6b820c31cd4f38
│                        │     │                   14ece3cf8f3 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:61c11774694f25c73a465da323da31256b0615622738675a427f0
│                        │     │                   ccc25dbea54 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1fc234f7c0a48085abd968ffc9a1e0d034f7924522a7e7952325d
│                        │     │                   c52369d5f83 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7b086e369cb3877318da88f2e7fb8ac23087916cd3a57795de5b2
│                        │     │                   502afc858a7 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:08019d441489f8a5c40d9df3e0ff5f794b7a7f0af6b2d1de412c8
│                        │     │                   c57f5747a9d 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:b4388e62e5ddc8b33fffdd535598197fef97f7fe220af1ebcefaa
│                              │                   48798d2da3c 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │      │                  GO-2026-7051       
│                        │      ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │      │                  ╰ UID : 19fa76dbda72d56d 
│                        │      ├ InstalledVersion: v1.45.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:ce9b6a3ecc208fcf07dfe53be8ede94417e530dbe7420795851f
│                        │      │                   cb53fefb8c4f 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:165cd86d0f83a50053ac7905779678b84f8812caedf4fe5d298b
│                        │      │                   ef1a6406b496 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:fd67bc1585d0eaaa5bc4e56fbb168d3719fc0391f712ad081d93
│                        │      │                   91e99cced289 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:692af17a9266c336b76621eb2c1e0becddf816753f962a83e631
│                        │      │                   04679a3a0bd2 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:0d98c7f0416764260c285091ceb840139dc7d0f18e8c4b536a85
│                        │      │                   9518c15a10ec 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:6ae654ab03ce1809bc61a34c02294817bc0076002f75905900f4
│                        │      │                   6132ba8546d1 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d2943740b7339415c725e4da9af51beb6c1db2d13921ca0c49b1
│                        │      │                   81eba257fbbb 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2b44dfef479f7d85188c4899a4b90a0de919f844cf66cab5718a
│                        │      │                   0ed237d50089 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:f1c56f7b3623a3b37c6cfbe294d0f147855356d6d95f9ff327eb
│                        │      │                   1cdfe779b9f3 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d04d11437d5faf82c18b726f0e449605740c3d96dd858931ca26
│                        │      │                   17d98efe52bd 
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
│                        │      │                  https://go.dev/cl/851666                                    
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
│                               ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                               │                  │         3ea19efbf28fe7433ba44 
│                               │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                               │                            eaa56c357ebdaad5b6fac 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:c484c74e44e51c2263eb79a1e90cd54e36ad27c6f0ef397f2a09
│                               │                   b3103fdaecc5 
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
│                               │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:aec6c32aec86dfbbbae9724fc5964f751edbe646b1dc568d65d40
│                        │     │                   10903c0ffd4 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d29dc47a7727128759615f304ff2bb07270756c72555996e681fe
│                        │     │                   57e19b2fddf 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:13e9053ceec1fa92244229bd4838112a4a554cca9ebe0917cebd5
│                        │     │                   4c4e4c76b6c 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:24e606d21c0c07670e2b51a11cf755d1de0def99cd80de851de64
│                        │     │                   992446fb585 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:81e9507b88d1c841214fc7a31743df3cdd43c82c94b8c87efe2db
│                        │     │                   5062181003b 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4448e9738ada778af47e9ef7a7aefebdbbcc0b9957443b383d1a2
│                        │     │                   8cb11f5d731 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f85c93ecd4fb530c09c652eca381b116f154d247889e088c728b3
│                        │     │                   6d3a07a2f8d 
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
│                        │     │                  https://go.dev/issue/82374                               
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:316b1d7e507643c6caf39709b1e28dcfd263f07468d666128d8c4
│                        │     │                   e73fc4e678a 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:0d712a3165e0a2224cff629b502d40caabb85d5d5b4935aa391d1
│                              │                   eeeff900476 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2cc996b274ca428239948e6cc0be59e415b6d19fa1ec619677fca
│                        │     │                   99d52aa3ea7 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b9d11be59aa1d1cfec882265cc184b2baeb86e6d7c1df42a18c26
│                        │     │                   dc2c0b6142b 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:97bd105a1144e1e90608ff6cb167e0cbe3e5dade8d6f70b15f52b
│                        │     │                   78df9e99472 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5913efa0c7df0cb675f96522dd11a07eacadb04368db9400cd438
│                        │     │                   14a1eeeac00 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:917081d5c899a5f5bc9a8e521159ed02f70b4f6e6caaa04f6fe4c
│                        │     │                   0feeb50bbf0 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4006447ff448546d0edcf56e3f138acd0497c3f2422a785dd0c4c
│                        │     │                   d3c5db4598b 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ea5bfa5efa8a32cbc897a716c97f79bdfb18e44dd9a45adc73a2a
│                        │     │                   9afc999be8b 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a30b7c931d2d82702d6d672e3e530343e036562931cbb4e22f1aa
│                        │     │                   79ad59e2ce5 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:ad7206a38a0bc7eefe5f3456e2e9829c2aba0190ca1a702a1c7d8
│                              │                   8bf3815e596 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:608b9b718afd847725e8482c770521efe0c6a1f6a7fc84e5bfe3c
│                        │     │                   37744ddef6e 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6732491eed906dfae5bd156b89d2c898b1ca46d71145b82bd4bda
│                        │     │                   faf203f1050 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5b32b263ebfb71de31bcbac13f8f1632f4c01d4069bc98ef4ad10
│                        │     │                   68af73732d4 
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
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97044          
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a319b2e185c82b178bef2333455d3734e2b052c93e66eac41afb5
│                        │     │                   8fe51a54d97 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:83ccf91217b586b1e3bbcd645c7149929a5392fda361da65153ee
│                        │     │                   91c031826e2 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a475fa47b6081d1c12a4305b12e513d0d78cbfc5ebe5fe2e7eca5
│                        │     │                   d7653c213bf 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d0f4d434c6ac865117a7e79af74500b719851dd8e579d6e368cd7
│                        │     │                   b17d5ecb264 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:80d2be30733ded30be401a52f150b9165f563f866b1ed00051e62
│                        │     │                   80c349c8a30 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:0752d5d586205271e92a895f2470f1b7617748a0d9edcb7d2815f
│                              │                   8f83c211d87 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b66e8131fa4a50fc8256a192fe6ef6b3174d9789b9869f42729d3
│                        │     │                   82a63ae2cf7 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d1530a0e81b34442940e83102183f57887012e7455fee07fe9e09
│                        │     │                   093578dcf8f 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a7cddc2f38ab94a1d29bb07835c8a6038670b784874a02bbea497
│                        │     │                   f45d8e8a08b 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2266afb388e9b82c11cc92d8e91b69aa8e57247a2d6bcf5be38a2
│                        │     │                   53bfae5043c 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d10995b1b2f49c43166442a9ffaee30066ea91e2b4ca5421b77b9
│                        │     │                   42cf4be7db3 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f5c1f6b3014bd5f967b5ab13e586746b1a1656e119265417d697a
│                        │     │                   cf12ddd8abf 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:900b4d39ff6098a7e8218b641265adec4ba0fb365f2dc28bb421e
│                        │     │                   b8e52ad85f6 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:addd27996bd3ea3e416fb6f51fe4b2dd1b224de1da83f8b0a1228
│                        │     │                   a6e281feb2e 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:d4b55703e115addd65255709e3c6f0407f65965d023e3685d335d
│                              │                   4468d31413b 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1ff338a6ff7507d884d0378265bb8114e47b6020975bb6edd81f0
│                        │     │                   b6024b547a4 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5f25fa4885f94f983f66e0cb680f559b6f440c6b9087969273165
│                        │     │                   c86d9a497d4 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c3ffcba20a7baabf8f793214efd875500edb1cb2f44df2ea9c124
│                        │     │                   df8b1a86a42 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3c4abe080e4f809d959c568470b9dfdbd9c8f381a8c41594465f8
│                        │     │                   ce38e7cce6d 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5026292db68d54833f5e545dfe6d86d87b7340b6b16884dac002b
│                        │     │                   cadbbe487c4 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:476ab7656060ab243052887440b52b116ef5a5c2d5383d74fc179
│                        │     │                   20675f3d42d 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:41a39098b2266f0f959f1da1ef38011c3db407988ad4a88b8e2b0
│                        │     │                   f985e6e0340 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b3e7c783c09ed4138998ad9bb997d3db9e6c164619cb3d7d1b45b
│                        │     │                   bc69f9af390 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:eddcd288671be78e7d6f9a848221aeca6293ff94cf804ab9be21f
│                              │                   706db03c7ce 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d9ef1c9171cab94581362f69a11cdd11a5b9766f2777704d77be9
│                        │     │                   60e33a462de 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:309c7db1271b741d9a8497b1f692485ffc35c966627276dd3ca21
│                        │     │                   08159838556 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f28c565352805ff1f16971868ded4f3ad4cf9c9f1537a47b4cb5b
│                        │     │                   33a58f715fd 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:85ad3600a07a4724e19fa5d956633a1506fc3ac32b8daabe035a7
│                        │     │                   24fc8af029a 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:94280c3c32d109214e4e51efb80e8fb747146c25089a674ba6328
│                        │     │                   041d2257b96 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:262f6666e971ca5f4682b3ffc9d5dd4a566c673b97209771da583
│                        │     │                   55ac2133b4d 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b0425b652878f95cdc1ea15417b6c57f3dc005189db36665431e6
│                        │     │                   c924be963be 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3eee8b866f453ca6178f18ca11b8e49d9c936493489e94f64f1bd
│                        │     │                   374c2673b59 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:18506f7718ac814f2d5f37e82544443f3563be48ad001d3a1d407
│                              │                   79cddb8b809 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │     │                  ╰ UID : 2c84e54be49ac2ee 
│                        │     ├ InstalledVersion: v0.58.0 
│                        │     ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c950c63a8d1a699351f8c1ac96c5fa8e84df8674c34ab0d2ec41f
│                        │     │                   ad203bf5b1a 
│                        │     ├ Title           : The golang.org/x/crypto/openpgp package is unmaintained,
│                        │     │                   unsafe by design, and has known security issues 
│                        │     ├ Description     : The golang.org/x/crypto/openpgp package is unsafe by design,
│                        │     │                    has numerous known security issues, is not maintained, and
│                        │     │                   should not be used.
│                        │     │                   
│                        │     │                   If you are required to interoperate with OpenPGP systems and
│                        │     │                    need a maintained package, consider
│                        │     │                   github.com/ProtonMail/go-crypto/openpgp which is a
│                        │     │                   maintained fork that aims to be a drop-in replacement for
│                        │     │                   this package. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                           
│                        │                        ────────────────────────────────────
│                        │                        https://go.dev/issue/44226          
│                        │                        https://go.dev/issue/81227          
│                        │                        https://pkg.go.dev/vuln/GO-2026-5932
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : ac67eb1b91bdc0a9 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f3c59a29556727479774795eb72963d84a5f76b51827c3857825c
│                        │     │                   8bf16a10f19 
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
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : ac67eb1b91bdc0a9 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7cab686eb6ea75a510bd57d1c1ae0d9b3143ff08d46527ce827bd
│                        │     │                   9a53e3e8fb8 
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
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c2c3345309c7936dc101249796579459a874aaa8bb630f65252e2
│                        │     │                   f1d4217e832 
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
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:87a49e900150af29220c82e94e08a2606a35c40d102d8211d82ae
│                        │     │                   410e4e2e97d 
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
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5eb109af6a98c32c3800bc1c06453c089589aa1efbf1053d9fc23
│                        │     │                   3ccac67a37f 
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
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c4a6f911f917f57855343046577bbbd1260cdd356f2a1f5a94bf2
│                        │     │                   d4623e29dba 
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
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e54d82e88e512051a92490c76f5e93ecf1dd808394f959dd1224f
│                        │     │                   852a8316d3d 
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
│                        ├ [8] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                        │     │                  │         ea19efbf28fe7433ba44 
│                        │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                        │     │                            aa56c357ebdaad5b6fac 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:476d94e2eebf7030ddd1643baf2c20a673837b0761d8c83e82d6a
│                        │     │                   40ea2d42361 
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
│                        ╰ [9] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
│                              │                  │         ea19efbf28fe7433ba44 
│                              │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
│                              │                            aa56c357ebdaad5b6fac 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:0f4a9696934f9c22a0e442a136d4642c5e93b9d6909de9f0a7721
│                              │                   da5b9eb00d8 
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
│                              │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-21728 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:779c7a8a77b879f157f6a242c9cee24c766df571ab7718a0e26d
│                        │      │                   a004c9282e53 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-28377 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:57b6759e5f63613299634a693feb30d07285be45c9518da7a58e
│                        │      │                   1677ee7be22a 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:67c1687f585af78472f65ac105b912861a8e96e6be66ddf87322
│                        │      │                   f312b0b8c7aa 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a97fe22f001109bcd171e62922cbf30c47efd2cf4d2480eb4da4
│                        │      │                   973de04c4f8c 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:cb80cec1a6a5c441fa0630d858f9fdacb514d669e230e2c5ba26
│                        │      │                   d574e304de6c 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:09da8a4268eb1ad7f99f2110cff8c1e1167638887ad669515748
│                        │      │                   9673595fd2d9 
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
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c881ba9607bf97cacbc656e2a4cfb38b53b2903699be38febf2c
│                        │      │                   2afeed4352f6 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:9c547661c06c1b75fcfc1606cb31fd2dddba814b6832e48cf3a5
│                        │      │                   6250979d64e9 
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
│                        │      │                  GO-2026-7037                                             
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8d56cd0eab1074c07346ca3f976a1453cc3f026c924e7f48866b
│                        │      │                   414d9235517b 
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
│                        │      ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                        │      │                  │         3ea19efbf28fe7433ba44 
│                        │      │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                        │      │                            eaa56c357ebdaad5b6fac 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c079c6212f2e3a9b014f51cbff46bb11ea5bb2b677cf2e8b05d1
│                        │      │                   5049d8a471fd 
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
│                               ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba
│                               │                  │         3ea19efbf28fe7433ba44 
│                               │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23
│                               │                            eaa56c357ebdaad5b6fac 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:47a0c7441335ca17a26d2102ce78929fb669f08e42b000d28cbc
│                               │                   92f8a1512208 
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
│                               │                  CWE-407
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
│                               │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:e747d59085f039d42d8d376b1f08774ddb63d94d238789edc6dae
                         │     │                   88e76ac72a8 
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:0b5d2cce5ff44718c8bfb9bdbc60838b0e7765ae11490f80c5dbd
                         │     │                   0dd6ec23c46 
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:b362feac6a49dc505f92923bc6257c7f9ef2f7a9870c26f23ce4c
                         │     │                   f18719c1737 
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:7c0ccc9de5f8b0c83dbf53420584fffdc4579cb25ee1b038ef0f2
                         │     │                   ee5b74e7589 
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
                         │     │                  CWE-1325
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:054e2ae01d3647764d0e91bc2495785f81618e57db642ab3c44aa
                         │     │                   7b0c06d484d 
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:3e9be7212cb2dc8d2d46676f85c9b9559acc1b961f5650829a8ac
                         │     │                   81cdcf65c6b 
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:7892a66c523fbd7b80180726a11f4ac1fcef83a3790d267a01bf6
                         │     │                   b6776252b3f 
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
                         │     ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                         │     │                  │         ea19efbf28fe7433ba44 
                         │     │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                         │     │                            aa56c357ebdaad5b6fac 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:857eceb2a4ad2159fd679b903233d5f39891653a38c4aeed4bdd2
                         │     │                   bc07de59c7e 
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
                               ├ Layer            ╭ Digest: sha256:58abdb243c732db0bdbdee12ff9305c889c97e7c7ba3
                               │                  │         ea19efbf28fe7433ba44 
                               │                  ╰ DiffID: sha256:29d419a076f3ce9b6a5f7ec3f3ff19ab8a74ef52c23e
                               │                            aa56c357ebdaad5b6fac 
                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
                               ├ DataSource       ╭ ID  : govulndb 
                               │                  ├ Name: The Go Vulnerability Database 
                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
                               ├ Fingerprint     : sha256:e9e6d4ba5aab6e2b1cd065f08bfe56a34baa02c66fc131a7beda2
                               │                   e6dd1180eae 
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
                               │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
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
