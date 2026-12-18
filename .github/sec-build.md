```yaml
╭ [0]  ╭ Target: nmaguiar/gcutils:build (alpine 3.25.0) 
│      ├ Class : os-pkgs 
│      ╰ Type  : alpine 
├ [1]  ╭ Target  : Java 
│      ├ Class   : lang-pkgs 
│      ├ Type    : jar 
│      ╰ Packages 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9ad30e5e62ce90554f79f7a7d4002d59ab0c2f3bd078f79ab4d05
│                        │     │                   fd5a114d000 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2b3e67e970da413a4e7500f1d89c73920a033b5074388b56b1350
│                        │     │                   ab9668b6461 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:92ea603f877a65badbc9db78ca5498c30da4e941474fb02658d33
│                        │     │                   a96296a2663 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 2076d26db3c2c4fa 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:931cb6495b755eb4619bda14960f07bfbc093742b2e7af7288cf7
│                        │     │                   946924f7a26 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0661a54f499c48fd120d5a4ab594fc5f7a1da5d0fe968332ed4f6
│                        │     │                   2b5c3c2dc23 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0d0b413dd815be775e7a7278d3c084655e649285e738cbd3f0bdc
│                        │     │                   8d3f44cb0ea 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0e265501db8349719525aed580facc069a62f2f7f368e3411e675
│                        │     │                   a198ee778ec 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : 2076d26db3c2c4fa 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:bc2740eb341ec93143eb5d97c986ae59f74e5ce91e9cbb3fdbc51
│                              │                   fd3fbb5d49f 
│                              ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content  ... 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : HIGH 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-923
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ╰ oracle-oval: 3 
│                              ├ References                                                                
│                              │                  ─────────────────────────────────────────────────────────
│                              │                  https://go.dev/cl/865664                                 
│                              │                  https://go.dev/cl/865947                                 
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                              │                  https://go.dev/issue/83349                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                              │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                              │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                              │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                              ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                              ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7a300ba0548132e4e95194de1193dba0d0e7aafe862883370404e
│                        │     │                   79092f4cab3 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0f8dc491c749ef0817b986421ece1f492423c2dae106822e9b6b6
│                        │     │                   8342bc456c3 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0d9d3d656411e85b115972c4d4d58f661bc74bdc417d154dbb7df
│                        │     │                   ad69c883c23 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : 7aa912e51a881ac2 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a97d1d5d2d5f5de81073370e2070ecaf3aace3e8173efb195ce25
│                        │     │                   cb72a9e4979 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ed812c576c1320fc663bf3b62b898f4f88441ae3cf2f6b3c1bd2d
│                        │     │                   5cef782007f 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4dadcd891bbc48fedcc91506d976309959315d513374653654b9e
│                        │     │                   93a1023ce36 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f437730d1a35e2fa63b1c6f0c0f3a0e8f3420f88010c5c1f060bf
│                        │     │                   f92bca253e0 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : 7aa912e51a881ac2 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:44256ccf7730149c6056030bc68126060a12adba306e53038f124
│                              │                   aff9d2f6599 
│                              ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content  ... 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : HIGH 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-923
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ╰ oracle-oval: 3 
│                              ├ References                                                                
│                              │                  ─────────────────────────────────────────────────────────
│                              │                  https://go.dev/cl/865664                                 
│                              │                  https://go.dev/cl/865947                                 
│                              │                  https://go.dev/cl/867325                                 
│                              │                  https://go.dev/issue/83349                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                              │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                              │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                              │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                              ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                              ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:70ccbfaaf94eef8be6112b66cc9f46f8a4ebb4982e92609171639
│                        │     │                   109a6d549c6 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9b5267a624b30dd1bb60a1efbc97b73fb112a2ed7ed8dfcfcee47
│                        │     │                   11ee7ec6e73 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b8bd163d485782d30d9a5c91f925c6d7549ded4b12c02b85a8f74
│                        │     │                   5780adc7c47 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : b54fb7aef4f36323 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:97bf543156541887a9bd14ac0e353924d9a24000355d5cb603932
│                        │     │                   8f9a3579314 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:78cdd7610c3de0d7dccab35716a1b7d5707b9f41f036560bfccd6
│                        │     │                   05c39e45d11 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5ba67b309fda41267e1060faa697091658cddc6207eae743cf5f1
│                        │     │                   7c8c97c1a65 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c2a64dccf1b6de92e3115515671c68b57af611de890373db49224
│                        │     │                   9a440a4dcf9 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : b54fb7aef4f36323 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:f596c66604ee42290c49701a06760ab6fa99ddd959ad38d196a73
│                              │                   f49b8b73cb8 
│                              ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content  ... 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : HIGH 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-923
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ╰ oracle-oval: 3 
│                              ├ References                                                                
│                              │                  ─────────────────────────────────────────────────────────
│                              │                  https://go.dev/cl/865664                                 
│                              │                  https://go.dev/cl/865947                                 
│                              │                  https://go.dev/cl/867325                                 
│                              │                  https://go.dev/issue/83349                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                              │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                              │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                              │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                              ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                              ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2fc89b3d9ca737f2a55fdda768808332d135cff898ac83cfd226d
│                        │     │                   e0fd9bebb67 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a00b23ffbc70c96e8003dd018179c1dd0b76fbbb459d86166b9d1
│                        │     │                   98a68783c80 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:698845c41a4e0e13bb9ec3b9bcc786942ce9688ab0fbc554c761c
│                        │     │                   9de600de3b2 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9b7f9554e7410af5ac04a372286e08dccbe1ef83cd34336a8dd9c
│                        │     │                   1a7a37f4019 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d07798c38c2754345fd5ae4dda558eff1b547d718808a4adaf480
│                        │     │                   91a0df07399 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e76b13d6ae0aa20f91de60beb29c1544658df3c775b074d0d4e37
│                        │     │                   1b8ec9ba4ce 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9a8a4038f3baa55a6bcd7b320c4f7aa3d95b9a539199f088e0b61
│                        │     │                   e0a4496da54 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:dd60f6abcd5b8a31fa9c3e18917329acd1c6ee7afc1c635d8134d
│                        │     │                   40673698f89 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:5b138ee8c3967eec64bb80b7c0fdeea640f3197c30d3806eab615
│                              │                   e1ef895aaf6 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ad27f28610f6bafee4432b3836341a8c6a03a7e7250e9114a7890
│                        │     │                   b4194c599eb 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fcf776289d86b900d32d0a9a42eefdd85eea6400aa8efb14c7b0a
│                        │     │                   e7529bdcc4a 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ff1608f6af86f4aaf8aca75de7a65c115c0681a284efc354eb6ed
│                        │     │                   ad1f54c8442 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4e78fc55f6ab1683b923c2888d4ba1f6ddc81245ec6fcd2244b2f
│                        │     │                   252f40a3f63 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1338917fa544d15d5393997c879d0f960323657670289fba2e3a2
│                        │     │                   77b0cab62de 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b5d8812a0fc1fb6ea8875b5338214479cc9319587f3543412ddb4
│                        │     │                   dd0b7a3c44a 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7a3bbff32c7107d268d816bb117065d61042986c00b89c5506e55
│                        │     │                   68eed2244ab 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7b2fef4bcd503526e56998f69b0c0358d399e4edd23102f9724af
│                        │     │                   f43003bf63c 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:416babd31f88bf59bca43f6809e1fba5edd1dbb42f9f03491e4a8
│                              │                   51c16efa94f 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7eb06d50c9319b7719e90802d5380d79098c7cbeeb3af14371502
│                        │     │                   e4834c08ade 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6cf5041840c7768c90a0c3579c73f273d70ab7760bf10ba039014
│                        │     │                   939268bc664 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2c15f534b873f1c131888c1ec2309f0d442c8e5dff4f0099bba24
│                        │     │                   a2343dada70 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : stdlib@v1.27.4 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                        │     │                  ╰ UID : e49cd6d72da35608 
│                        │     ├ InstalledVersion: v1.27.4 
│                        │     ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2ceb5dd2e133d6f36675e8e51baca7add8dadd4a46262f9f75aa8
│                        │     │                   d9a1877f8ff 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:12383bdc849e2b522a8606d3d5ea19701c959982c07d208108695
│                        │     │                   0d85c285783 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7da834f63c8eec06e2b2f7acc0148d34438742dc8a229a62ddbf2
│                        │     │                   5d0dd78d0b5 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c2bcd6c65d81f12e915ef3e530db454c6c1be0c1012bddc5f0a67
│                        │     │                   b735aaf681e 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ╰ [7] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.4 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.4 
│                              │                  ╰ UID : e49cd6d72da35608 
│                              ├ InstalledVersion: v1.27.4 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:61c72df900bfa988e96e8b5b0c1823d63798693136c44488305a0
│                              │                   e5e1db2d3d2 
│                              ├ Title           : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content  ... 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : HIGH 
│                              ├ CweIDs                  
│                              │                  ───────
│                              │                  CWE-923
│                              ├ VendorSeverity   ╭ amazon     : 3 
│                              │                  ╰ oracle-oval: 3 
│                              ├ References                                                                
│                              │                  ─────────────────────────────────────────────────────────
│                              │                  https://go.dev/cl/865664                                 
│                              │                  https://go.dev/cl/865947                                 
│                              │                  https://go.dev/cl/867325                                 
│                              │                  https://go.dev/issue/83349                               
│                              │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                              │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                              │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                              │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                              ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                              ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:944d6120e364f9ec3b2fdb88e74048f2fc4ac1028f10b59739eb5
│                        │     │                   e89527fe488 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:01090fa9cea7bfce905f4d7e38e354237fce556f6338cad0096ae
│                        │     │                   78337d96ae5 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ee60ab4efb8d2e2ba91f74b05d1d75673dd94ad592c45295f8307
│                        │     │                   91d20e20fab 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b95047b165791cfd161422d25684592a2e143da8a0e742feea5ad
│                        │     │                   9e2f12d8cf7 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a3ef990814047f04ce392af37ca99499cc620e70d65913e1b2d69
│                        │     │                   1bd397fd1c7 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:25f0991bbfb642561c3b01ffe1aa42178199eae86e9d1dd9d7dec
│                        │     │                   546037b6ea2 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ad19a32c227fd4ec5179b2967420668be84f58acb4219672f59d2
│                        │     │                   badf3b6346b 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:02c2cd8ca5b37f77804ec8efde22166205256f3ab32ad9ae3d0b8
│                        │     │                   79688fcb9ac 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:dda251e815781e3b380bad404d899597805348346af63298e9626
│                              │                   23fdb2c1ac6 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:44a689dee78267ea7511952dbe4d70302ea9b064275b63015527a
│                        │     │                   b796fe41eb4 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:25a75642762786dc8f47038d49b2756035daf3c823b007bdb5552
│                        │     │                   26c277c115a 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ab9fc95bdaadda57e89e52fc1d79db295eafe2007fa7d6a78cdbe
│                        │     │                   258be991f0a 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9a9ba1075c9d9175c426ef03b568b1a586e0f9e9f529f50c734d6
│                        │     │                   3a8f501b1f6 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:64cf1746c5256f7f0b8591dad6adb95e1947eeb417ea9afcc2095
│                        │     │                   cfc8343334a 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:02875207bb5abc82998752267246d4cb99284099a9b4efcf0d3b6
│                        │     │                   89d5e3582e3 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5cf297e3fd41366c2d91f527527dac21996268d2e6dd89599b9b9
│                        │     │                   b3398d83cb1 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3d21d8c32089f6adb802b7a6e3c5e3879c70644260cb746b7c20d
│                        │     │                   6e7b4e367e0 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:4a4d54210977e6649c987684ba5cfe89a871ab1c29d4b21aeb4e1
│                              │                   9703f56af55 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:08506516ea3658f97caa51e5d024e867b8bc789e15965b54be0d
│                        │      │                   d4e9154e02c4 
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
│                        │      ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:97c17fb133370762e423d47a835bc9154267a1a3c9d35df2046e
│                        │      │                   cb42791b8dad 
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
│                        │      ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c5b00c49a0285061bf4e302477a3852a06ef9f9cdc2100db20df
│                        │      │                   2dace359d0c2 
│                        │      ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum siz ... 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:abf237cf344e4d07a3373d213553b636a680064a1a2719abf081
│                        │      │                   c268b74477ee 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │      │                  https://go.dev/cl/862201                                 
│                        │      │                  https://go.dev/cl/868107                                 
│                        │      │                  https://go.dev/cl/868481                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/issue/82948                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7f8dec7557531c461a5628d75d8101cfbae28c0d14ec99225ef7
│                        │      │                   26be193604c9 
│                        │      ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum siz ... 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:dcc79546e4b9f9c4212b71674d808587a342cd717a4d63d2905b
│                        │      │                   75ea28db60fc 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │      │                  https://go.dev/cl/862201                                 
│                        │      │                  https://go.dev/cl/868107                                 
│                        │      │                  https://go.dev/cl/868481                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/issue/82948                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e02b9048a267d2bf9712cc80bc50eb0b225ea71bf29dbe342be4
│                        │      │                   8fcd24f57e39 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870223                                 
│                        │      │                  https://go.dev/issue/83243                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:0f7f57915208ca0fde3f9f55b80a9d5354eed43997b85442e9c3
│                        │      │                   36cb71d66ce3 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870224                                 
│                        │      │                  https://go.dev/issue/83244                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │      ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:dfcd99db18761bba1f2995d33b47d9b4df459317768c48c811e9
│                        │      │                   565c94971032 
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
│                        │      ├ VendorSeverity   ─ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870225                                 
│                        │      │                  https://go.dev/cl/871243                                 
│                        │      │                  https://go.dev/issue/83251                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:59451d2f1c2af235cf24d3c2d7cecf95f9ef41bddc1cb12cdc02
│                        │      │                   4285be2b8f99 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/865664                                 
│                        │      │                  https://go.dev/cl/865947                                 
│                        │      │                  https://go.dev/cl/867325                                 
│                        │      │                  https://go.dev/issue/83349                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                               ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                               │                  │         d344b4a3b31a7a94032e6 
│                               │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                               │                            0fcda4dae9a767e27dd3b 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:3660ccc73c4945b3e665191059a445b2c7e7bd8c31753a3c8e69
│                               │                   5e91462c95ce 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1a99847113e1ea292c74b679b62982d97adbc725134a1aaf131b8
│                        │     │                   57de988a8ef 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d0c5de02122c42ae7031ecf504886e947c9abce66cb15e25f774a
│                        │     │                   ad2b4c0aa58 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d87dd0ea1854f1a8ef7f46ec337e400743a88a3b2b0fbd24a989d
│                        │     │                   a03c73a8f5f 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:91ae4edb6768a63439c3c7440e9f0b1127d3371e52b81847ee040
│                        │     │                   d2313086fd3 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:0bb2b63b5d5aab19a510ad8a8bc36be26c236e122bf71da573716
│                        │     │                   e8236b27bb8 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8ef9f2001f664a0f749751c9776d31ff2865f4c856ffa47c2bb82
│                        │     │                   0c713bcf89e 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:125711b6d8c02c2aaa26179585d31b2e8a6fdcdb8570d06a4d39b
│                        │     │                   bee4e1eb5da 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:af6dfa4135963c2820dd51a307227cda032429bf5eadca7cce1b1
│                        │     │                   833815b28be 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:cd8555765cf2224a0657007c23a2b6121bc0f2a75701188afed94
│                              │                   610569bdc37 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9f70e2ac3eb92794d788ea44a1af4c2eed333c0f7afccc7852ee9
│                        │     │                   bbb24dcb773 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:557b080d8dfbb7068deeb5754bf0cd6be2ced18fbd92abe0b904f
│                        │     │                   44e59583070 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f377ea19dfd8bd39690ede41e9de2f4628d204607a6485318fc19
│                        │     │                   6248de8105a 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1169d89fded7cb4aa7480dadf07a84728aedeecbe00d5fe1ea6ee
│                        │     │                   0099b55b557 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e07300be004981e31baca9cccf2bcef25313b5c0166204b40f19e
│                        │     │                   34d6c95a4ab 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4bafd4c631d2072bf0867791f1e9c31dadab60544fcb5e6ff93e2
│                        │     │                   b45086ab452 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ce1f48ac1568fd005c769d646fc8197c6791ed4275fccbdc5d1a4
│                        │     │                   456d63e5b28 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d93cf2e342067687cc0fb50b2cbcabeb7a8b8b6fed9b77a66a53d
│                        │     │                   df64688dd0a 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:7f628867a1a16cc6fffa5a083005849fbe972fc22e5b27424896e
│                              │                   d9fa8929b8d 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:97260ecee38ec4676c07961ba90784ebe5fbbbc65a9bc30d9ccc4
│                        │     │                   802c1753e74 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d7607c7dfe57139c2da82662e94083e79cfb5d2174bd913409b16
│                        │     │                   9a25b7d45be 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:efc1be3f7968306b9894d9b6b166bd60e6fab0b96590f0a64ecc7
│                        │     │                   255250a27ac 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b32e38415f91499b084f097140834238397b1884e94e9c9148aec
│                        │     │                   2776ce8ae52 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c7972d710fac4b5430238717d81228d33e80789cba8e4384726b4
│                        │     │                   a74d189431c 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bffe9feb73417f495cfadf4fee208b35f35accc7c6a9cd702f4b8
│                        │     │                   9ec77db4804 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:922f7837e9a36e3a5a540311cfc5f00d430cb0af271c0e1ff1498
│                        │     │                   7b54b111dd4 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:45d727b501d741ec9c6c9302ec8dd7aef12b287dff6f6a02c45cc
│                        │     │                   a3fdf0eae24 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:5815b1c41ac0c5189d5310633fc6604a50d0d38dd4f81013f7bda
│                              │                   fddeb24cf75 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:74eb612a9f2032a7442943a66a0672be94067f6bd9df6feb80aec
│                        │     │                   74973fd683a 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d3da841bf0872a17e0cda4688190b465325d605099678a8859d33
│                        │     │                   65c07de04a4 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:da4e4322032799a0022ed9d5497226603c8153bf2d25826cb71d5
│                        │     │                   4cba2da6eac 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1c6a5b92d890110d1fd7a668d518e57bbc70b7ef6830200a0652b
│                        │     │                   101876b91ff 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:467be1a07ad3f33ced6b92939e97c86d5216da1cdd81c330e6a3c
│                        │     │                   096dabb0671 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9d1332ed1905c6df3e0544a125804b7310832025ab24c367f83dd
│                        │     │                   59e05a4cb20 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c4cb70fecab4001ed2f27d49888a637321a78ca230ef13dedbdaa
│                        │     │                   f37dab40a86 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ce6da78b7b4b468c6b24d2a08535acab721d6a8cbff09f102923b
│                        │     │                   4b66be625cf 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:74bb29ad7c8f0ed6be567e8622d6a21df0707251aec8a4e605446
│                              │                   d83d3c2daee 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7f6078647544711aa2f1f68cc01475cf398cadf3d9373b373473b
│                        │     │                   4362a4debdc 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:61de4492714553e698730f47e62664788b050448351b9711884bd
│                        │     │                   54d70074bd0 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c290b306df71288f6be824bcab97e8a8803ee77b3515018e4bee3
│                        │     │                   bed10802ee7 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:824144f23789fbb16cb8a794a521381220e7f69be5b16116cfc2b
│                        │     │                   b43b28f3405 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:37f813eaf28f48f006ef9fae9c18aaa43c61754fe5d7cfa2b17f5
│                        │     │                   f39e26e809e 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e4e42852ecbb8b9ecd5004ddd8143debfc6355e4a865c7e73b007
│                        │     │                   d9fbb33aee6 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4977152d73b8cb8bdf41222bac37c149013adcdaec2ab82066194
│                        │     │                   17461c0def0 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:34aeb367b29e279c0d2c325c9e7ebec3dc62aed52e777b0ec4201
│                        │     │                   bc87e58d41b 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:45662f9c257e1b867356fee80af5d65fd082cb8bf82407c80972c
│                              │                   27fb76ec023 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b00253a5f5f9798d1d2411781723dfce85662ac0cde888369b07d
│                        │     │                   2a039d107ea 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d6bf076203735324838486fe88509939bf08c4dc9aafaa118d2b1
│                        │     │                   7a6a74fe31b 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8eb56839c092e9a8508c2d07af925afe7ca871facc4e22b902ffa
│                        │     │                   50081710bab 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7d02f7033b9cb666489919ad3da718690976f39638cfb5924b1dc
│                        │     │                   64663914b9a 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:13aecab25c0a88c82d503d7ca2ebc4450c6371688b56bfa3301d6
│                        │     │                   221df189b25 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c848716295cec87389aeb805237eb35cbccd41a9c7a7ff507d017
│                        │     │                   fa18bce8304 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:88bd316c54050b0e7adaac27f0ef8de3a69e4d07865c7297ac17c
│                        │     │                   da73cc91a76 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fc296da71970ce49d6de8dd307ca49911cf851ec9b2652d3ebb32
│                        │     │                   52bbbe052f5 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:1617a616868c2436b2e53a33b20ed375a498be4941244b889b1c8
│                              │                   66c74690d8c 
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │     │                  ╰ UID : 2c84e54be49ac2ee 
│                        │     ├ InstalledVersion: v0.58.0 
│                        │     ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:539cff44a5e857685000af94268deb22d6cbef2a146b77fd126d0
│                        │     │                   c2b7dfe0e29 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7127f22f73340347431b66c8fdea159430879a9cef39fe4e87545
│                        │     │                   f49538079d2 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a9cedfedbbc8338d91ef0602c6ed226d0d8e76454c90f1588b32e
│                        │     │                   ba5b855f0a2 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f8f4b3f2933bf84871c016ef84b0117b4231999632540c7ba91d8
│                        │     │                   ca6597bba4b 
│                        │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum siz ... 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │     │                  https://go.dev/cl/851666                                 
│                        │     │                  https://go.dev/cl/851765                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/cl/868822                                 
│                        │     │                  https://go.dev/issue/82374                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f6d589865c48f47c2173fab08ad491f85d209d0d1a061217b8694
│                        │     │                   1efd6444d09 
│                        │     ├ Title           : A malicious backend returning a very large number of
│                        │     │                   trailers could ca ... 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon     : 3 
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │     │                  https://go.dev/cl/862201                                 
│                        │     │                  https://go.dev/cl/868107                                 
│                        │     │                  https://go.dev/cl/868481                                 
│                        │     │                  https://go.dev/cl/868821                                 
│                        │     │                  https://go.dev/issue/82948                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f8898b2d396ad8bcce845e07ccb1b3e155675fab2050c3b22511d
│                        │     │                   986329485e4 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870223                                 
│                        │     │                  https://go.dev/issue/83243                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3e2e7bf2899bbc4a0442c2a6aa3cc6ac080fd029abff34d1e029e
│                        │     │                   7cdd2a3d5d3 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870224                                 
│                        │     │                  https://go.dev/issue/83244                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7b2170ac96ec5132a5145d001daba5f2398351f09c66afd3f1873
│                        │     │                   44cf8e85306 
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
│                        │     ├ VendorSeverity   ─ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/870225                                 
│                        │     │                  https://go.dev/cl/871243                                 
│                        │     │                  https://go.dev/issue/83251                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [8] ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                        │     │                  │         344b4a3b31a7a94032e6 
│                        │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                        │     │                            fcda4dae9a767e27dd3b 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7ee92b27d023060df742281fede10035a74a01821ac35161a5f43
│                        │     │                   b542834ff6a 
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
│                        │     │                  ╰ oracle-oval: 3 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://go.dev/cl/865664                                 
│                        │     │                  https://go.dev/cl/865947                                 
│                        │     │                  https://go.dev/cl/867325                                 
│                        │     │                  https://go.dev/issue/83349                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                              ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
│                              │                  │         344b4a3b31a7a94032e6 
│                              │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
│                              │                            fcda4dae9a767e27dd3b 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:bc3879ef45ce17f83853e8b75eed683e82b105e5dc73de70f38a3
│                              │                   fde5473a092 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-21728 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:1d20f7f8989b4bf30ce706a341d351964dddd4ced033a8bcfc89
│                        │      │                   99aea96a7ac5 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-28377 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:9b55867a0e4eb6c8afc66f4a9b735c37f780a3642327247f5d31
│                        │      │                   33a915f594e6 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:019a97b10a8197e8e60931063831cbae675ad4c36d6db704a797
│                        │      │                   e39078e62627 
│                        │      ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum siz ... 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:efba16246cfe7d6f756e2b0c723e7f2493b77c0f043c64729ec4
│                        │      │                   7165859a093b 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │      │                  https://go.dev/cl/862201                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868481                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/issue/82948                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d5308d16cae4d2763c1c438be09b7d9377cb3d9a1584314f66b8
│                        │      │                   1a6c082c734e 
│                        │      ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum siz ... 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │      │                  https://go.dev/cl/851666                                 
│                        │      │                  https://go.dev/cl/851765                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/cl/868822                                 
│                        │      │                  https://go.dev/issue/82374                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7051                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:1db710a40e7156106c0560c9c679fe98728df15a85f208cd53ed
│                        │      │                   ed78dbe83d3d 
│                        │      ├ Title           : A malicious backend returning a very large number of
│                        │      │                   trailers could ca ... 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon     : 3 
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │      │                  https://go.dev/cl/862201                                 
│                        │      │                  https://go.dev/cl/868107                                 
│                        │      │                  https://go.dev/cl/868481                                 
│                        │      │                  https://go.dev/cl/868821                                 
│                        │      │                  https://go.dev/issue/82948                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7052                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8f11c4a95e5e31f15262c7a676fdc2444b716ddd3c7d686760ae
│                        │      │                   06a3d0ee9bd8 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870223                                 
│                        │      │                  https://go.dev/issue/83243                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7037                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:b82fc7a27e705e8d07d3a0be22df4f2c95dc2b9f6b5086143197
│                        │      │                   4730835a3b15 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870224                                 
│                        │      │                  https://go.dev/issue/83244                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7039                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
│                        │      ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c64d43174b37ac614ee48ed5a3fbfc8108931a8d28f3cb631037
│                        │      │                   9c65e23ec049 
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
│                        │      ├ VendorSeverity   ─ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/870225                                 
│                        │      │                  https://go.dev/cl/871243                                 
│                        │      │                  https://go.dev/issue/83251                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7038                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97053 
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
│                        │      ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                        │      │                  │         d344b4a3b31a7a94032e6 
│                        │      │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                        │      │                            0fcda4dae9a767e27dd3b 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8df77f2289ccde6710e66e4ac2e11291b89c365d0f26b90b1204
│                        │      │                   aa60d38da265 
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
│                        │      │                  ╰ oracle-oval: 3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://go.dev/cl/865664                                 
│                        │      │                  https://go.dev/cl/865947                                 
│                        │      │                  https://go.dev/cl/867325                                 
│                        │      │                  https://go.dev/issue/83349                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │      ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
│                        │      ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
│                               ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aa
│                               │                  │         d344b4a3b31a7a94032e6 
│                               │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da0
│                               │                            0fcda4dae9a767e27dd3b 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:6856884518185dc63f9e5a6c17daba16441c30e2007b4e6dfdb2
│                               │                   c1178b99f787 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:11850530937c5d19cbdc39605194797a39ab69c96ef2d28a840a2
                         │     │                   0875527cc25 
                         │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
                         │     │                   maximum siz ... 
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
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
                         │     │                  https://go.dev/cl/851666                                 
                         │     │                  https://go.dev/cl/851765                                 
                         │     │                  https://go.dev/cl/868821                                 
                         │     │                  https://go.dev/cl/868822                                 
                         │     │                  https://go.dev/issue/82374                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:8a3e0d137538bb393d2726814c823274a4e07dcce9012744f7b28
                         │     │                   643725ccb9f 
                         │     ├ Title           : A malicious backend returning a very large number of
                         │     │                   trailers could ca ... 
                         │     ├ Description     : A malicious backend returning a very large number of
                         │     │                   trailers could cause excessive consumption in ReverseProxy,
                         │     │                   due to inefficient trailer deduplication in the net/http
                         │     │                   server. The server now handles deduplication of large
                         │     │                   numbers of trailers more efficiently. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-407
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
                         │     │                  https://go.dev/cl/862201                                 
                         │     │                  https://go.dev/cl/868107                                 
                         │     │                  https://go.dev/cl/868481                                 
                         │     │                  https://go.dev/cl/868821                                 
                         │     │                  https://go.dev/issue/82948                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:07426963c27223afe67fbe1714cf4f855d9959f290c0b28e7cd22
                         │     │                   3f7f2f9739c 
                         │     ├ Title           : Conversion of Unicode hostnames to ASCII did not limit the
                         │     │                   maximum siz ... 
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
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97044           
                         │     │                  https://go.dev/cl/851666                                 
                         │     │                  https://go.dev/cl/851765                                 
                         │     │                  https://go.dev/cl/868821                                 
                         │     │                  https://go.dev/cl/868822                                 
                         │     │                  https://go.dev/issue/82374                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97044.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7051                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.41Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:46.767Z 
                         ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:1db0984aa4876535e71f0f4b6fc1e8784cfed243b87ea8338b658
                         │     │                   0129cdc870d 
                         │     ├ Title           : A malicious backend returning a very large number of
                         │     │                   trailers could ca ... 
                         │     ├ Description     : A malicious backend returning a very large number of
                         │     │                   trailers could cause excessive consumption in ReverseProxy,
                         │     │                   due to inefficient trailer deduplication in the net/http
                         │     │                   server. The server now handles deduplication of large
                         │     │                   numbers of trailers more efficiently. 
                         │     ├ Severity        : HIGH 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-407
                         │     ├ VendorSeverity   ╭ amazon     : 3 
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://advisory.echohq.com/cve/CVE-2026-97047           
                         │     │                  https://go.dev/cl/862201                                 
                         │     │                  https://go.dev/cl/868107                                 
                         │     │                  https://go.dev/cl/868481                                 
                         │     │                  https://go.dev/cl/868821                                 
                         │     │                  https://go.dev/issue/82948                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97047.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7052                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.54Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:47.487Z 
                         ├ [4] ╭ VulnerabilityID : CVE-2026-97048 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:2819756c5369c6df262dc4d4b3fd6900d6271065a632953781117
                         │     │                   4fffdd658fe 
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
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/870223                                 
                         │     │                  https://go.dev/issue/83243                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97048.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7037                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.653Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:48.137Z 
                         ├ [5] ╭ VulnerabilityID : CVE-2026-97049 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:89b84db263ecd9a84a5aaf829fd3565303e385f9768e3cb2f77c0
                         │     │                   1fbd2f03760 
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
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/870224                                 
                         │     │                  https://go.dev/issue/83244                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97049.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7039                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.75Z 
                         │     ╰ LastModifiedDate: 2026-12-16T16:20:00.517Z 
                         ├ [6] ╭ VulnerabilityID : CVE-2026-97050 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:cd05948470c2eca4c0c542a0e89c46f6f7930fbbc08d0921ae92c
                         │     │                   54a762c1c0c 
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
                         │     ├ VendorSeverity   ─ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/870225                                 
                         │     │                  https://go.dev/cl/871243                                 
                         │     │                  https://go.dev/issue/83251                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97050.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7038                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.867Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:48.76Z 
                         ├ [7] ╭ VulnerabilityID : CVE-2026-97053 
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
                         │     ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                         │     │                  │         344b4a3b31a7a94032e6 
                         │     │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                         │     │                            fcda4dae9a767e27dd3b 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:c6dc70bf2c2a4f6381320094a828fbea9f70f5ad2c248fbf724dc
                         │     │                   b0082f19c7c 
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
                         │     │                  ╰ oracle-oval: 3 
                         │     ├ References                                                                
                         │     │                  ─────────────────────────────────────────────────────────
                         │     │                  https://go.dev/cl/865664                                 
                         │     │                  https://go.dev/cl/865947                                 
                         │     │                  https://go.dev/cl/867325                                 
                         │     │                  https://go.dev/issue/83349                               
                         │     │                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97053.html         
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-115888.html    
                         │     │                  https://pkg.go.dev/vuln/GO-2026-7049                     
                         │     ├ PublishedDate   : 2026-12-10T22:21:08.98Z 
                         │     ╰ LastModifiedDate: 2026-12-15T19:19:49.403Z 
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
                               ├ Layer            ╭ Digest: sha256:de82e37ffae3cad76309176a86349efb35989ca99aad
                               │                  │         344b4a3b31a7a94032e6 
                               │                  ╰ DiffID: sha256:4ce2019917cc2ed1ed16074d1609ba62ed491341da00
                               │                            fcda4dae9a767e27dd3b 
                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
                               ├ DataSource       ╭ ID  : govulndb 
                               │                  ├ Name: The Go Vulnerability Database 
                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
                               ├ Fingerprint     : sha256:8cb3cdaa0cc66ef208b5d7a911633e99ad6c422109e486d69f12c
                               │                   44f2c8a0b30 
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
