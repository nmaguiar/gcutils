```yaml
╭ [0]  ╭ Target: nmaguiar/gcutils:build (alpine 3.25.0) 
│      ├ Class : os-pkgs 
│      ╰ Type  : alpine 
├ [1]  ╭ Target  : Java 
│      ├ Class   : lang-pkgs 
│      ├ Type    : jar 
│      ╰ Packages 
├ [2]  ╭ Target  : Node.js 
│      ├ Class   : lang-pkgs 
│      ├ Type    : node-pkg 
│      ╰ Packages 
├ [3]  ╭ Target  : Python 
│      ├ Class   : lang-pkgs 
│      ├ Type    : python-pkg 
│      ╰ Packages 
├ [4]  ╭ Target         : usr/bin/prometheus 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : GO-2026-5932 
│                        │      ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/crypto 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │      │                  ╰ UID : f2194b741b0a1729 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e21d178680cb86c1c30007d89a1f8f99a8c8b105225a25176e00
│                        │      │                   6cb311b0fbfa 
│                        │      ├ Title           : The golang.org/x/crypto/openpgp package is unmaintained,
│                        │      │                   unsafe by design, and has known security issues 
│                        │      ├ Description     : The golang.org/x/crypto/openpgp package is unsafe by
│                        │      │                   design, has numerous known security issues, is not
│                        │      │                   maintained, and should not be used.
│                        │      │                   
│                        │      │                   If you are required to interoperate with OpenPGP systems
│                        │      │                   and need a maintained package, consider
│                        │      │                   github.com/ProtonMail/go-crypto/openpgp which is a
│                        │      │                   maintained fork that aims to be a drop-in replacement for
│                        │      │                   this package. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                           
│                        │                         ────────────────────────────────────
│                        │                         https://go.dev/issue/44226          
│                        │                         https://go.dev/issue/81227          
│                        │                         https://pkg.go.dev/vuln/GO-2026-5932
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b2f352ccdd945f30 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:6ee169c34574afbca060780aa1e26afa264c34207ec8170b554b
│                        │      │                   cb0bd878361e 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b2f352ccdd945f30 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:96bb169c483ff725a664422a02553d78fb876c03d7d4f151b8da
│                        │      │                   c25861cfbcc3 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b2f352ccdd945f30 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:5913648f65b55c324561775d45f7fef64ac20f48a18af20b09a0
│                        │      │                   706ca7be6018 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b2f352ccdd945f30 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c536521cccd23aec699c3d1e115a9fa83705cb39569c67c20fe1
│                        │      │                   56c69392b9a9 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7fc18fed89e8a080 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2d1e61d263fdc5a732f4dd88312cb4ac66c7a9bf9d9c064fde40
│                        │      │                   285a893d61cc 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7fc18fed89e8a080 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:61c0c7fbeeeafc4d612b04716b5e28733d181abd5a7216d4c87f
│                        │      │                   c14a29a70c17 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7fc18fed89e8a080 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:4791e9926bc55a28adcb68ee471cca56995c887587c6a6134e10
│                        │      │                   30eb47e93d03 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7fc18fed89e8a080 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:29a3db26f94fb4327dfd8becd4b836c1ca01a5a3b5ad7c02ce26
│                        │      │                   c164832a8fef 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7fc18fed89e8a080 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:4f9c6a0192e01504f9db6c27295cbbddc48d04c44a9166d7fefb
│                        │      │                   69fd79e80823 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7fc18fed89e8a080 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c83d038582f41a223f524cb129654ff92d30f61ce96a86879f60
│                        │      │                   dac3e179f66f 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [11] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 7fc18fed89e8a080 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:8ff32b3ef5663065b5547476e6392efebdad7fabe65bd5942057
│                               │                   4fbbaa816b8c 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [5]  ╭ Target         : usr/bin/promtool 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : GO-2026-5932 
│                        │      ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/crypto 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │      │                  ╰ UID : 432a375e36dd19bd 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e8a0339fd8eafca39095ec176fc626276b86a4ba2596c70bc3b2
│                        │      │                   b6aca07792ed 
│                        │      ├ Title           : The golang.org/x/crypto/openpgp package is unmaintained,
│                        │      │                   unsafe by design, and has known security issues 
│                        │      ├ Description     : The golang.org/x/crypto/openpgp package is unsafe by
│                        │      │                   design, has numerous known security issues, is not
│                        │      │                   maintained, and should not be used.
│                        │      │                   
│                        │      │                   If you are required to interoperate with OpenPGP systems
│                        │      │                   and need a maintained package, consider
│                        │      │                   github.com/ProtonMail/go-crypto/openpgp which is a
│                        │      │                   maintained fork that aims to be a drop-in replacement for
│                        │      │                   this package. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                           
│                        │                         ────────────────────────────────────
│                        │                         https://go.dev/issue/44226          
│                        │                         https://go.dev/issue/81227          
│                        │                         https://pkg.go.dev/vuln/GO-2026-5932
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 7bf64e331062b40 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:1eb1eb7a1be484e93f6ebc51770b2bbc37d6200cf0dcedc6252a
│                        │      │                   4e1461f7010a 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 7bf64e331062b40 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:3eadd317a8d4b6b12656a03f5472e5d539880035920800db2125
│                        │      │                   80ab12d5ca0c 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 7bf64e331062b40 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:b5eecfb90af49c0939373395c31ba66eecd4aa1cd71ee37cf714
│                        │      │                   37573fba4150 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 7bf64e331062b40 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:ed2f8dd67803ff8ea7f1fd8a468d4bcc80200a1949fb995111b1
│                        │      │                   562b4b3aa6f6 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7c38b8addeabcb18 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:73f476156752e0c215055eb0142117316b7a55d0ad0acd6c71a1
│                        │      │                   63a1a9c324b2 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7c38b8addeabcb18 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:5da247cf68dac66e0c67f80f599ac3d24cca060288ff5f093621
│                        │      │                   a86a3f31966e 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7c38b8addeabcb18 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2422be14c492822902bdf67d380c7fc8cd495cc670cb6065616c
│                        │      │                   d62ccfae7543 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7c38b8addeabcb18 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:eae1745463e19e4dd1ae3a2e6d9995b7597994cdc0871d4875f4
│                        │      │                   be44a97dc8b2 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7c38b8addeabcb18 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c7b8a5fde0cf3f52815ab884fd72cb65ee66e0acfe39d53ff786
│                        │      │                   92937711f310 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 7c38b8addeabcb18 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:b883759ed5298d3060a386a4cc9c4491de38724f223d7b9a162a
│                        │      │                   09ea916ddef9 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [11] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 7c38b8addeabcb18 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:33d520b8e88cdb2d1bb27072fc534babcbe728b6cb203229962d
│                               │                   2f009bbd9e93 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [6]  ╭ Target         : usr/share/grafana/bin/grafana 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-137181 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-637h-v79h-mvqf
│                        │     ├ PkgID           : github.com/openfga/openfga@v1.18.3 
│                        │     ├ PkgName         : github.com/openfga/openfga 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/github.com/openfga/openfga@v1.18.3 
│                        │     │                  ╰ UID : ec99f68f79f53825 
│                        │     ├ InstalledVersion: v1.18.3 
│                        │     ├ FixedVersion    : 1.23.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-137181 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:76919b45fc1789919aa7b762a208646d3c00f551ace8ee403283c
│                        │     │                   937eaf9c765 
│                        │     ├ Title           : github.com/openfga/openfga: OpenFGA: Unauthorized access via
│                        │     │                    request evaluation timeouts and query caching 
│                        │     ├ Description     : OpenFGA is an authorization and permission engine built for
│                        │     │                   developers. From 1.10.3 until 1.23.0, Check and BatchCheck
│                        │     │                   requests, and ListObjects and StreamedListObjects requests
│                        │     │                   when --listObjects-pipeline-enabled=false, can return
│                        │     │                   incorrect authorization results when the model uses
│                        │     │                   relations that directly or indirectly include and, or, or
│                        │     │                   but not and a server-side deadline expires before evaluation
│                        │     │                    finishes. When the authorization model contains such a
│                        │     │                   relation and --check-query-cache-enabled is set,
│                        │     │                   cancellation of an unfinished Check by the client, a
│                        │     │                   deadline, or another settled branch can also cache an
│                        │     │                   incorrect result that later requests reuse. This issue is
│                        │     │                   fixed in version 1.23.0. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-863
│                        │     ├ VendorSeverity   ╭ ghsa  : 3 
│                        │     │                  ├ nvd   : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V40Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/
│                        │     │                  │        │            VI:H/VA:N/SC:H/SI:H/SA:N 
│                        │     │                  │        ╰ V40Score : 7.1 
│                        │     │                  ├ nvd    ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H
│                        │     │                  │        │           /A:N 
│                        │     │                  │        ╰ V3Score : 5.9 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.8 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-137181       
│                        │     │                  https://github.com/openfga/openfga                           
│                        │     │                  https://github.com/openfga/openfga/commit/9b420733fc2ef7607e3
│                        │     │                  287405ebaad144c90775e                                        
│                        │     │                  https://github.com/openfga/openfga/releases/tag/v1.23.0      
│                        │     │                                                                               
│                        │     │                  https://github.com/openfga/openfga/security/advisories/GHSA-6
│                        │     │                  37h-v79h-mvqf                                                
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-137181             
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-137181             
│                        │     ├ PublishedDate   : 2026-11-30T18:18:37.987Z 
│                        │     ╰ LastModifiedDate: 2026-12-03T19:24:28.61Z 
│                        ├ [1] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │     │                  ╰ UID : 1b756d46ddc0b5bc 
│                        │     ├ InstalledVersion: v0.58.0 
│                        │     ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:972a949b12b4308e22ce75ad89549ffff90fb074122b1b5821770
│                        │     │                   74feb5daf2d 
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
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97044 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7051
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : c6aab1616edc703 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:524f10060683bfecaa69a9ec81d641d49e77bb0f4ce2cf1bb4010
│                        │     │                   1bfc18f780b 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97047 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-7052
│                        │     ├ PkgID           : golang.org/x/net@v0.62.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.62.0 
│                        │     │                  ╰ UID : c6aab1616edc703 
│                        │     ├ InstalledVersion: v0.62.0 
│                        │     ├ FixedVersion    : 0.64.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:aa9f82ffb45ceed628979759034fbd726c049e9657c2720f2b361
│                        │     │                   0bd4b05e41d 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:aeddc7900e2f102db8c881c1e3491778009d533ecbbe757a4c057
│                        │     │                   3d7837098aa 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:81b413d26b734c4ff55b425a7761f8e2d410c091b32951ad1262e
│                        │     │                   df57f650d5f 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4f722b2efca16c68242d3cebd9b69673dbcbe6534ea899da0aca9
│                        │     │                   0c51129ac85 
│                        │     ├ Title           : [all: avoid excessive allocations in MIME media type decoding] 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870223                                 
│                        │                        https://go.dev/issue/83243                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5f5b43041974d9012465facafbd7253f4b6af749c634c1330fb62
│                        │     │                   14568127441 
│                        │     ├ Title           : [mime/multipart: don't pin a large content-disposition header] 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870224                                 
│                        │                        https://go.dev/issue/83244                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [8] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:034eb33bb43f43609b281e26909de18d3da3a9773fb56f88bb66f
│                        │     │                   38e836b8284 
│                        │     ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │     │                   decoding in encoding/json 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870225                                 
│                        │                        https://go.dev/cl/871243                                 
│                        │                        https://go.dev/issue/83251                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [9] ╭ VulnerabilityID : CVE-2026-97053 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:25ee8308ad42644192aa6ac3e548f1977cf6fdcbeddde7c88d5a4
│                              │                   3e88504e67f 
│                              ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : UNKNOWN 
│                              ╰ References                                                                
│                                                 ─────────────────────────────────────────────────────────
│                                                 https://go.dev/cl/865664                                 
│                                                 https://go.dev/cl/865947                                 
│                                                 https://go.dev/cl/867325                                 
│                                                 https://go.dev/issue/83349                               
│                                                 https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                 https://pkg.go.dev/vuln/GO-2026-7049                     
├ [7]  ╭ Target         : usr/share/grafana/data/plugins-bundled/cloudwatch/gpx_grafana_cloudwatch_datasource_l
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:82a9dfebe4623e54b96729cb08cf9b7c43213d7ebe289ff2422a3
│                        │     │                   457001f55fb 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9a30aef36b5af4a02a3f42844b209629e457ad707888259359e10
│                        │     │                   7053dc2c305 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97054 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6859
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 1dd1a71c78bd7fc2 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3a7af93539bb1a0aa627c5812e28611960ea6ae9393af65a1b047
│                        │     │                   5295550067d 
│                        │     ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │     │                   condition when handling oversized HTTP/1 requests 
│                        │     ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                        │     │                    "Connection: close" header is automatically set without
│                        │     │                   synchronization, which might race with another header being
│                        │     │                   set explicitly in the server handler. As a result, an HTTP/1
│                        │     │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                        │     │                   crash due to runtime panic if its handler reads the request
│                        │     │                   body concurrently with writing the response header. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-362
│                        │     │                  CWE-820
│                        │     ├ VendorSeverity   ╭ alma       : 2 
│                        │     │                  ├ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ├ oracle-oval: 2 
│                        │     │                  ├ photon     : 2 
│                        │     │                  ├ redhat     : 2 
│                        │     │                  ╰ rocky      : 2 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 5.9 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │     │                  https://bugzilla.redhat.com/2571442                          
│                        │     │                  https://bugzilla.redhat.com/2571443                          
│                        │     │                  https://bugzilla.redhat.com/2571444                          
│                        │     │                  https://bugzilla.redhat.com/2571445                          
│                        │     │                  https://bugzilla.redhat.com/2571446                          
│                        │     │                  https://bugzilla.redhat.com/2571447                          
│                        │     │                  https://bugzilla.redhat.com/2571448                          
│                        │     │                  https://bugzilla.redhat.com/2571449                          
│                        │     │                  https://bugzilla.redhat.com/2571450                          
│                        │     │                  https://bugzilla.redhat.com/2571451                          
│                        │     │                  https://bugzilla.redhat.com/2571452                          
│                        │     │                  https://bugzilla.redhat.com/2571453                          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │     │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │     │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │     │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │     │                  https://go.dev/cl/862185                                     
│                        │     │                  https://go.dev/issue/82563                                   
│                        │     │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │     ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │     ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:f9eb506334ad742425afd0769aa4b508ba0b9f7cc4e8b88264dbc
│                        │     │                   afb0dd373c2 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d14d863aa639703b8b6c79005209a68eb5d4d30400416b2172338
│                        │     │                   1aaafab5d20 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:89c83f0be0a6945c7b3a3dcce1a88c36de8bfdd92d1c9ef4dee1c
│                        │     │                   241400bcda4 
│                        │     ├ Title           : [all: avoid excessive allocations in MIME media type decoding] 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870223                                 
│                        │                        https://go.dev/issue/83243                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:ef18a25175c7d32c155d306a7e293621977e6f2169036f420a576
│                        │     │                   839b70c9b63 
│                        │     ├ Title           : [mime/multipart: don't pin a large content-disposition header] 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870224                                 
│                        │                        https://go.dev/issue/83244                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:27012f090e2c3cdacbd400807d15b68b53823db36c26f559eca63
│                        │     │                   a76cc79b21a 
│                        │     ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │     │                   decoding in encoding/json 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870225                                 
│                        │                        https://go.dev/cl/871243                                 
│                        │                        https://go.dev/issue/83251                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 1dd1a71c78bd7fc2 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:db45d85022c9469a46695552da481a8ffa6901d97ee389fa5de4b
│                              │                   1f153d82113 
│                              ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : UNKNOWN 
│                              ╰ References                                                                
│                                                 ─────────────────────────────────────────────────────────
│                                                 https://go.dev/cl/865664                                 
│                                                 https://go.dev/cl/865947                                 
│                                                 https://go.dev/cl/867325                                 
│                                                 https://go.dev/issue/83349                               
│                                                 https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                 https://pkg.go.dev/vuln/GO-2026-7049                     
├ [8]  ╭ Target         : usr/share/grafana/data/plugins-bundled/elasticsearch/gpx_grafana_elasticsearch_dataso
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:65bfd6a0d5c8964bf45fd82d195955bdd737109b959bee9c2a60f
│                        │     │                   82512a69a23 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:46b2c5d7038c1fc2b723a1890e9171556989c436c70f0658e681a
│                        │     │                   7072516c563 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97054 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6859
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : 42c697bd1adfd28c 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:646627ff7ddfa784130eb8e110311e422e1987210696900117d51
│                        │     │                   4de76e794aa 
│                        │     ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │     │                   condition when handling oversized HTTP/1 requests 
│                        │     ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                        │     │                    "Connection: close" header is automatically set without
│                        │     │                   synchronization, which might race with another header being
│                        │     │                   set explicitly in the server handler. As a result, an HTTP/1
│                        │     │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                        │     │                   crash due to runtime panic if its handler reads the request
│                        │     │                   body concurrently with writing the response header. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-362
│                        │     │                  CWE-820
│                        │     ├ VendorSeverity   ╭ alma       : 2 
│                        │     │                  ├ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ├ oracle-oval: 2 
│                        │     │                  ├ photon     : 2 
│                        │     │                  ├ redhat     : 2 
│                        │     │                  ╰ rocky      : 2 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 5.9 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │     │                  https://bugzilla.redhat.com/2571442                          
│                        │     │                  https://bugzilla.redhat.com/2571443                          
│                        │     │                  https://bugzilla.redhat.com/2571444                          
│                        │     │                  https://bugzilla.redhat.com/2571445                          
│                        │     │                  https://bugzilla.redhat.com/2571446                          
│                        │     │                  https://bugzilla.redhat.com/2571447                          
│                        │     │                  https://bugzilla.redhat.com/2571448                          
│                        │     │                  https://bugzilla.redhat.com/2571449                          
│                        │     │                  https://bugzilla.redhat.com/2571450                          
│                        │     │                  https://bugzilla.redhat.com/2571451                          
│                        │     │                  https://bugzilla.redhat.com/2571452                          
│                        │     │                  https://bugzilla.redhat.com/2571453                          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │     │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │     │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │     │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │     │                  https://go.dev/cl/862185                                     
│                        │     │                  https://go.dev/issue/82563                                   
│                        │     │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │     ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │     ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9f34299b0dbe545377cc438cb68fe8490aff8245701721f0d7aaa
│                        │     │                   b6bf68de3ea 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:453494305bf452651424bdf97ae89eda8936765a01a7da554f654
│                        │     │                   031ea2a79f4 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:70f8e7d42a3e93395161d046ddb4cbdc43923a91bfa56329e1950
│                        │     │                   74f2201978d 
│                        │     ├ Title           : [all: avoid excessive allocations in MIME media type decoding] 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870223                                 
│                        │                        https://go.dev/issue/83243                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e942eb05ab7c436141b054612718881eb732b2d95a5e8c9e14ba7
│                        │     │                   72e7b2373f8 
│                        │     ├ Title           : [mime/multipart: don't pin a large content-disposition header] 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870224                                 
│                        │                        https://go.dev/issue/83244                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:85110694661d16c28d2cca63390fb3160b11f04c3b2c98a264c85
│                        │     │                   15e16667394 
│                        │     ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │     │                   decoding in encoding/json 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870225                                 
│                        │                        https://go.dev/cl/871243                                 
│                        │                        https://go.dev/issue/83251                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 42c697bd1adfd28c 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:95d78afb8764df2fa9cc23338ce734accd9196223b1b8c48cd963
│                              │                   998a7275713 
│                              ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : UNKNOWN 
│                              ╰ References                                                                
│                                                 ─────────────────────────────────────────────────────────
│                                                 https://go.dev/cl/865664                                 
│                                                 https://go.dev/cl/865947                                 
│                                                 https://go.dev/cl/867325                                 
│                                                 https://go.dev/issue/83349                               
│                                                 https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                 https://pkg.go.dev/vuln/GO-2026-7049                     
├ [9]  ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-postgresql-datasource/gpx_grafana_post
│      │                  gresql_datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 12ffa375839e7098 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a0ff61430fed534ef92c3e83f8e04f4dc7d78a74b21e4caba99b
│                        │      │                   70949d0553b1 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 12ffa375839e7098 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a697b1b0c64b47acd68c05f717d633dfdd4740cb29e5bd0bf75a
│                        │      │                   b8bc76006330 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 12ffa375839e7098 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:ce161c16d4efe38998df50a0c3f06c1e7a686e3c55d91ce75803
│                        │      │                   583880cccefe 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 12ffa375839e7098 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:09c479381c83270322e21881d3917931725a375fa538fa51f449
│                        │      │                   907a2f32085e 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 78ff9acc83d4ee90 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a62f7ab40effe0b3abfbfdc138b47d6fea984c4cc49637044b02
│                        │      │                   111263fa4ebe 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 78ff9acc83d4ee90 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c128c0f067b2885505d316ebe2a09fcf4feac97868defa8cf88c
│                        │      │                   74c65a73729a 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 78ff9acc83d4ee90 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c99d0e82222621944d99764c8f8f76abba8bf2181ff7667d7e0a
│                        │      │                   663488cd923b 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 78ff9acc83d4ee90 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e344055952a2ebf594a5b9fc35ddcad60fa940efb86ff697a8c9
│                        │      │                   4f882f4a3b49 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 78ff9acc83d4ee90 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7dee2815b3dd174369f2a82251ca0c3c524e964a04d5ccf0af4b
│                        │      │                   e8c9fc11b441 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 78ff9acc83d4ee90 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:32a87d33cfb63f837ff12777d7bebdd60ba674ed92ff495a34d1
│                        │      │                   ceb037230ecc 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 78ff9acc83d4ee90 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:0b77362af6937ae4e7707db5c3278e9c8d4a0865ac3b2b4c7f4f
│                               │                   2afcccb3c14c 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [10] ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-pyroscope-datasource/gpx_grafana-pyros
│      │                  cope-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 24feaac1a7f10ab5 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:20a3f81af8f527b5edea941885bc9bebfb947734441202aaf15e
│                        │      │                   afb1273ec042 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 24feaac1a7f10ab5 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7de0e296c7ad62d2db93872c2a0ad6a98efee5c0e1d59f84fd20
│                        │      │                   f348691f1118 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 24feaac1a7f10ab5 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:4a62acb04c66e4751eb0a331638b51169b134bb20f5d7a893a4b
│                        │      │                   33263ac8ff9c 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 24feaac1a7f10ab5 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a3d7b506c99d3e93c2cde1b1dea7bf978393e3fd2d31c3f293a7
│                        │      │                   5de60e78ca59 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 85ec2cf042eec6bd 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7ae990b4c279ee4491576b4f7953b7a8a44a653c80f155a4604e
│                        │      │                   30dab2b00b76 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 85ec2cf042eec6bd 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:bf8c1cec7fd6f413340904a6266d83305b418776bffb0c5983b1
│                        │      │                   fc38f945c4a8 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 85ec2cf042eec6bd 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c478e210ab1372f20fba373d4409b20c4fbb1035f87c40ac6832
│                        │      │                   2618da4259f6 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 85ec2cf042eec6bd 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8baca2f4f037b20acdfc14d8a267bae57c5efaaa7913ca965e00
│                        │      │                   1d3915be17ec 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 85ec2cf042eec6bd 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:ad50eeb94969f1b5b5560224fdde729513ee09b373ed64864233
│                        │      │                   f6353031cdcd 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 85ec2cf042eec6bd 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:5afa88a2c7846ec225aee6fa9b23d9fcb2b6ffc0405dcc9df26e
│                        │      │                   0cc86255b4ac 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 85ec2cf042eec6bd 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:e951c305169d7cbf721705fa92cf1883d5456365cff3032f3c7e
│                               │                   54583a248685 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:458b9712fc79327efc2e36fbef048e4e384b0b89fe43ac613955
│                        │      │                   509177d10221 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:3e4090921ade444058fbaa65be2e4489071397dacb57ee03c04a
│                        │      │                   b70038f1f886 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:47782b4fdfcedd1c0cc5a71577de97a1266929ee8f8d358041c4
│                        │      │                   f157e7282dbe 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:6b509263b5d65dfb79b79523885e80964875716dc054da5b98be
│                        │      │                   a2a436cc9665 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f9d23ae3a2c57249 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:016bbb93352232e0ca180870216e244205662af60ac21908dee3
│                        │      │                   6958c7059955 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d533bffbcc5830216a2b90035611f0ecbb29cbb6786a9eb500ca
│                        │      │                   f2356558635a 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:79104efee26997734c6edac40b8b1dc447be534c79cddbc6026d
│                        │      │                   58c8d43889ed 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:bd3199c8ea7755e2b930bb80fad40ac1c6e5d0844fda1e09a891
│                        │      │                   162c39c01ffb 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:49baaa2a39fba6c4fbfd900886bd3dc1e755f8b2d0aed86c9b02
│                        │      │                   f7c759e2a31d 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2f8074929236e85615ef469f9bf79388c62581ac594521264ba7
│                        │      │                   fe6fba7507d6 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : f9d23ae3a2c57249 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:44e7a173078346f3cb1494838286d48e76be7c842526f2ff7186
│                               │                   f4811573826b 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [12] ╭ Target         : usr/share/grafana/data/plugins-bundled/jaeger/gpx_grafana-jaeger-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b5cf763486e6b0b6 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e5c7d2175cb4fde0403567b2584168deb8acc074eb06b1bb20ee
│                        │      │                   2616a1737265 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-7049                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b5cf763486e6b0b6 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:034c65f5296d0782134683b935397ec0dacffe2e26a3490144c5
│                        │      │                   08b7064d8ec7 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b5cf763486e6b0b6 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:78e7ab88b7257cc0cbf6cee3c3df126cf0a5ca0e27aab27561ec
│                        │      │                   ea565cfae20d 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : b5cf763486e6b0b6 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a41033b39e2f9129ddf9eb1707779b251ed68261b4c0ad6ea038
│                        │      │                   cbdaa34a4101 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f1bce7629babe35a 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:510e409638431b5f73d700a76ad732ab667ef6c6e1c9e2833564
│                        │      │                   98da03868d98 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f1bce7629babe35a 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e8352bc10493e0700340a91ec2393c78c361a4f2d42bc6e363d9
│                        │      │                   b650b8a3bdf4 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f1bce7629babe35a 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:42d25a9eb947cae26b8fa298d583560d6c0a4387b18732c440c3
│                        │      │                   11c2c9f1235c 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f1bce7629babe35a 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c70dd01b8536187b4708c5c2f8d52608b00fb687487fc91d5492
│                        │      │                   e2e4cb149b25 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f1bce7629babe35a 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:81d5bee53628139c89186de8d89e2702efdb575aa2b559b8d8ea
│                        │      │                   a5fb47f1d903 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f1bce7629babe35a 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:836a83fdc59bfa67d75fe77d84c36603c90365f6ec0c3c79e044
│                        │      │                   bc82d1b1c511 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : f1bce7629babe35a 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:a852bb2898635715cb88edf123b52f1ed1982b3c86208373c00e
│                               │                   0c521f152e9c 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [13] ╭ Target         : usr/share/grafana/data/plugins-bundled/loki/gpx_grafana-loki-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-128085 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-q7gw-24fr-5p69
│                        │      ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.46.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.46.0 
│                        │      │                  ╰ UID : 10ba5a59e548f6df 
│                        │      ├ InstalledVersion: v1.46.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:7a555048e6ad375846e5ebaa19ed67c2353d3ae46ba63017d615
│                        │      │                   22e57ae45aea 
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
│                        │      ├ PkgID           : go.opentelemetry.io/otel/sdk/log@v0.22.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/sdk/log 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk/log@v0.22.0 
│                        │      │                  ╰ UID : 19523d1006fa621 
│                        │      ├ InstalledVersion: v0.22.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:639e61c5e7b23b8200092f0ee8e3da634e38a6f518cb732c136b
│                        │      │                   903ba59e984b 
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
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-128085 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-q7gw-24fr-5p69
│                        │      ├ PkgID           : go.opentelemetry.io/otel/trace@v1.46.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/trace 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/trace@v1.46.0 
│                        │      │                  ╰ UID : a1919cb9320ac388 
│                        │      ├ InstalledVersion: v1.46.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:b65aa3db570302d230bfc12a242b1967b780db0254546b48f626
│                        │      │                   559e32bc9d59 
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
│                        ├ [3]  ╭ VulnerabilityID : GO-2026-5932 
│                        │      ├ PkgID           : golang.org/x/crypto@v0.57.0 
│                        │      ├ PkgName         : golang.org/x/crypto 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.57.0 
│                        │      │                  ╰ UID : 8222d7366255a98c 
│                        │      ├ InstalledVersion: v0.57.0 
│                        │      ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e8b32db6a3fc40177f49aa071ed285e35d5677ceb544cd8e6816
│                        │      │                   8067fcf02826 
│                        │      ├ Title           : The golang.org/x/crypto/openpgp package is unmaintained,
│                        │      │                   unsafe by design, and has known security issues 
│                        │      ├ Description     : The golang.org/x/crypto/openpgp package is unsafe by
│                        │      │                   design, has numerous known security issues, is not
│                        │      │                   maintained, and should not be used.
│                        │      │                   
│                        │      │                   If you are required to interoperate with OpenPGP systems
│                        │      │                   and need a maintained package, consider
│                        │      │                   github.com/ProtonMail/go-crypto/openpgp which is a
│                        │      │                   maintained fork that aims to be a drop-in replacement for
│                        │      │                   this package. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                           
│                        │                         ────────────────────────────────────
│                        │                         https://go.dev/issue/44226          
│                        │                         https://go.dev/issue/81227          
│                        │                         https://pkg.go.dev/vuln/GO-2026-5932
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.60.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.60.0 
│                        │      │                  ╰ UID : a0b6bde3813753f1 
│                        │      ├ InstalledVersion: v0.60.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:6d791bba0f1e3af9317e23edf90ed001e0bcd07ee22187021fff
│                        │      │                   835d97660008 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.60.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.60.0 
│                        │      │                  ╰ UID : a0b6bde3813753f1 
│                        │      ├ InstalledVersion: v0.60.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:103c299e4e822ff50cc98dba2882c52a4d363e38bf547a3c1ee0
│                        │      │                   0218148dfc81 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.60.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.60.0 
│                        │      │                  ╰ UID : a0b6bde3813753f1 
│                        │      ├ InstalledVersion: v0.60.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2e471db8b73c0a0e52d757041d135d04213d39fea1dadc4d4b0a
│                        │      │                   2977b413dc0c 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.60.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.60.0 
│                        │      │                  ╰ UID : a0b6bde3813753f1 
│                        │      ├ InstalledVersion: v0.60.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:ef90e2e5ca4c3bc44b5b70c7c4079b6df8ad107a8257a2d97f70
│                        │      │                   9810eaba752c 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f0e003c1978537b4 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:262fd2117399eb289470685ef35e50ce0a17fe7435e3cb0c3d45
│                        │      │                   bcc5065b6f87 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f0e003c1978537b4 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d4c9b25933b00fd3dcead6debc3d3796d86975335cd5ce922d62
│                        │      │                   7bfa12fe7c80 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f0e003c1978537b4 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:95912732dab19e7c32cd7539ca3d48973f29190137f156f3bf0a
│                        │      │                   0894d48c8072 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [11] ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f0e003c1978537b4 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:0d47a894b0e5037072bf509ba59c46f8dfc962fc5fa96eafc9c2
│                        │      │                   c1d51d555197 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [12] ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f0e003c1978537b4 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7d8f80ffecd57f750a35a9e68e08e3a42397fae720da77d288d6
│                        │      │                   150cc90071f0 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [13] ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : f0e003c1978537b4 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:caadda28ddadba715ab1bc95349cc5b9a2dffb14a7196c2a00c1
│                        │      │                   e69c87df6d70 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [14] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : f0e003c1978537b4 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:455d354007cf4f96a26d3431f9b4d6f12f920f0b4fa4a71afecd
│                               │                   5ca2446d4ee0 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [14] ╭ Target         : usr/share/grafana/data/plugins-bundled/mssql/gpx_grafana-mssql-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : GO-2026-5932 
│                        │      ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/crypto 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │      │                  ╰ UID : 32ce2df3321000e9 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:9683a738d0c90e77060db2dbc7fc867d2e4cc07575240a7e2c53
│                        │      │                   dde65e71efe2 
│                        │      ├ Title           : The golang.org/x/crypto/openpgp package is unmaintained,
│                        │      │                   unsafe by design, and has known security issues 
│                        │      ├ Description     : The golang.org/x/crypto/openpgp package is unsafe by
│                        │      │                   design, has numerous known security issues, is not
│                        │      │                   maintained, and should not be used.
│                        │      │                   
│                        │      │                   If you are required to interoperate with OpenPGP systems
│                        │      │                   and need a maintained package, consider
│                        │      │                   github.com/ProtonMail/go-crypto/openpgp which is a
│                        │      │                   maintained fork that aims to be a drop-in replacement for
│                        │      │                   this package. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                           
│                        │                         ────────────────────────────────────
│                        │                         https://go.dev/issue/44226          
│                        │                         https://go.dev/issue/81227          
│                        │                         https://pkg.go.dev/vuln/GO-2026-5932
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 110395b92a7212c4 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:5379758a295370ef3520db9c8cc84aeabc25bb8109c9f9f0a739
│                        │      │                   90d557c37143 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 110395b92a7212c4 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:86a661499829562d25c67d1c1fc43b85e2cbd8527cd2d0bf6ca6
│                        │      │                   5227a4307437 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 110395b92a7212c4 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:eba884d47da7629890a0c2da8b685a28c59e03074b0cdd57e54b
│                        │      │                   027fff60c09f 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 110395b92a7212c4 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:ea565af51b5b253f75a1c5951da49efeb02861fbe457217a96df
│                        │      │                   4bcaaa793216 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : ca9811e69a206d44 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:efe82b024ce6cde877fecf69f85a8896ddddb9a950abf11498b4
│                        │      │                   820abf7f6df0 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : ca9811e69a206d44 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:bb1b2cbe5c70c5eb9df282bf9a9711c4b85d1455269a25a7a4a7
│                        │      │                   ec87982bbb24 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : ca9811e69a206d44 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:639c57eff71be34afc233688f4e0cf44c09d9ae4db2071a1e03a
│                        │      │                   312a743597db 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : ca9811e69a206d44 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:470432744b6d0dcc44bd10af99547aaece28646824a573bad73f
│                        │      │                   11fe3ec82c61 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : ca9811e69a206d44 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:005eaaf84c59d38f14546e708cd5aa4dcea97a50d97b294a21d9
│                        │      │                   da400d14644c 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : ca9811e69a206d44 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:45fc37373c54d30c4a77e734eb8aa1347165a8954f16313557c0
│                        │      │                   1f433da44ce4 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [11] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : ca9811e69a206d44 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:af73cf492807b80abdccd99350b163fcaa0095ae1bdb087ea544
│                               │                   5bc00e5def61 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [15] ╭ Target         : usr/share/grafana/data/plugins-bundled/mysql/gpx_grafana-mysql-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-128085 
│                        │      ├ VendorIDs                           
│                        │      │                  ───────────────────
│                        │      │                  GHSA-q7gw-24fr-5p69
│                        │      ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.46.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.46.0 
│                        │      │                  ╰ UID : dfc94af6cc74888b 
│                        │      ├ InstalledVersion: v1.46.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:01a6bb2fa964d5489f82f0a1997adfe7e2801103a4a629e65221
│                        │      │                   632f913c72d2 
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
│                        │      ├ PkgID           : go.opentelemetry.io/otel/trace@v1.46.0 
│                        │      ├ PkgName         : go.opentelemetry.io/otel/trace 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/trace@v1.46.0 
│                        │      │                  ╰ UID : f18f325076fcb080 
│                        │      ├ InstalledVersion: v1.46.0 
│                        │      ├ FixedVersion    : 1.47.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:41f9b398a565243103152895f2c55111aa708329332faea4dcbb
│                        │      │                   f4243bd2b85b 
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
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:cfb2020f8927becfb8433e2aef5f9c2a4937d2180b2c468ff29f
│                        │      │                   2fdafaf44b94 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-78669 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6611
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.60.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78669 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:271f8d1be10a00037976acba3499285b23ae5ac5481e951577f4
│                        │      │                   e3b9d58b42f0 
│                        │      ├ Title           : net/http: net/http/internal/http2: golang.org/x/net/http2:
│                        │      │                   net/http: Denial of Service via excessive HTTP/2 SETTINGS
│                        │      │                   frames 
│                        │      ├ Description     : A malicious HTTP/2 peer can cause excessive CPU consumption
│                        │      │                    in the client or server by opening a large number of
│                        │      │                   streams and then sending many small SETTINGS frames
│                        │      │                   containing SETTINGS_INITIAL_WINDOW_SIZE values. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ├ redhat     : 3 
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98617             
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78669        
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78669               
│                        │      │                  https://bugzilla.redhat.com/2484207                          
│                        │      │                  https://bugzilla.redhat.com/2515815                          
│                        │      │                  https://bugzilla.redhat.com/2515820                          
│                        │      │                  https://bugzilla.redhat.com/2515839                          
│                        │      │                  https://bugzilla.redhat.com/2548344                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2484207          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515820          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-27145
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56860
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-98617.html         
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98617                
│                        │      │                  https://github.com/golang/go/issues/81742                    
│                        │      │                  https://go.dev/cl/847186                                     
│                        │      │                  https://go.dev/cl/847308                                     
│                        │      │                  https://go.dev/issue/81742                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI    
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78669.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-98617.html         
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78669              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6611                         
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1               
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78669              
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9     
│                        │      ├ PublishedDate   : 2026-10-08T23:17:04.01Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.857Z 
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-78659 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6603
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.60.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78659 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a3961f74f14f324d01f910586fac26f1111dca1948275d1dd32b
│                        │      │                   29d3fd5de2cc 
│                        │      ├ Title           : net/http: golang.org/x/net/http2: golang: net/http: Denial
│                        │      │                   of Service via HTTP/2 trailer header memory exhaustion 
│                        │      ├ Description     : When "Trailer" headers are sent by a client, the HTTP
│                        │      │                   server internally uses the header values to populate the
│                        │      │                   Request.Trailer map passed to the server handler. Because
│                        │      │                   Request.Trailer is a map, each entry incurs memory
│                        │      │                   overhead. For HTTP/2 servers, a malicious client can
│                        │      │                   exploit this by sending a "Trailer" header that declares a
│                        │      │                   large number of fields, causing the server to allocate a
│                        │      │                   disproportionate amount of memory while bypassing
│                        │      │                   Server.MaxHeaderValueCount and Server.MaxHeaderBytes
│                        │      │                   limits. This exploit is not applicable for HTTP/1 servers,
│                        │      │                   which do not support multiplexing a large number of
│                        │      │                   requests over one TCP connection, and whose
│                        │      │                   Server.MaxHeaderBytes are calculated differently. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78659         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78659                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81857                     
│                        │      │                  https://go.dev/cl/847185                                      
│                        │      │                  https://go.dev/cl/847314                                      
│                        │      │                  https://go.dev/issue/81857                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs     
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78659.html              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-104779.html         
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78659               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6603                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78659               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.27Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T16:35:35.9Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-78660 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6610
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.60.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78660 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:9fdb8ed3bb99bb1d82027b4492438dd91781638a4e04a1803225
│                        │      │                   bd1129c111c3 
│                        │      ├ Title           : net/http: golang: golang.org/x/net/http2: net/http: HTTP
│                        │      │                   response smuggling via malformed HTTP/2 framing headers 
│                        │      ├ Description     : Historically, we have been rather lax about malformed
│                        │      │                   framing-related headers in our HTTP/2 implementation, as
│                        │      │                   they cannot interfere with HTTP/2 framing. However, this
│                        │      │                   makes it possible for our HTTP/2 implementation to forward
│                        │      │                   responses containing such headers to an HTTP/1 client when
│                        │      │                   acting as a reverse proxy. If the HTTP/1 client also does
│                        │      │                   not behave strictly enough, this can result in response
│                        │      │                   smuggling. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-444
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 3 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ├ rocky      : 2 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :H/A:N 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :H/A:N 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093             
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:93464             
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78660        
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78660               
│                        │      │                  https://bugzilla.redhat.com/2548334                          
│                        │      │                  https://bugzilla.redhat.com/2548336                          
│                        │      │                  https://bugzilla.redhat.com/2548344                          
│                        │      │                  https://bugzilla.redhat.com/2556068                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2402034          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-11395
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html         
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:93464                
│                        │      │                  https://github.com/golang/go/issues/81115                    
│                        │      │                  https://go.dev/cl/835145                                     
│                        │      │                  https://go.dev/cl/836385                                     
│                        │      │                  https://go.dev/issue/81115                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78660.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-103499.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78660              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6610                         
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1               
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78660              
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9     
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.51Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.243Z 
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-78663 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6612
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.60.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78663 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2edfba0ab6fb6e73c0dd6a1714dd19e151ea5ecfe2f0ff5d4710
│                        │      │                   5fa1b0b17a39 
│                        │      ├ Title           : net/http: net/http/internal/http2: golang:
│                        │      │                   golang.org/x/net/http2: golang: flow control limit bypass
│                        │      │                   via double refund in HTTP/2 server 
│                        │      ├ Description     : The HTTP/2 server can refund connection-level flow control
│                        │      │                   twice for the same data: Once when a client resets a stream
│                        │      │                    (refunding data for any sent-but-unread portion of the
│                        │      │                   stream), and again when a request handler reads the
│                        │      │                   buffered data. A malicious client can exploit this to
│                        │      │                   bypass the configured connection-level flow control limit
│                        │      │                   (MaxReceiveBufferPerConnection). Total buffered data is
│                        │      │                   still limited by the concurrent stream limit and
│                        │      │                   stream-level flow control. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-675
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ azure  : 3 
│                        │      │                  ├ bitnami: 4 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ├ rocky  : 3 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :H/A:H 
│                        │      │                  │         ╰ V3Score : 9.1 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:L 
│                        │      │                            ╰ V3Score : 5.3 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78663         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78663                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81743                     
│                        │      │                  https://go.dev/cl/847187                                      
│                        │      │                  https://go.dev/cl/847310                                      
│                        │      │                  https://go.dev/issue/81743                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78663               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6612                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78663               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.647Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.42Z 
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97032 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6617
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.60.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97032 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:6293ea17841345e55cc9f6d05d4a46ddc8b72103d8cef05f6bc1
│                        │      │                   6b0844d9869f 
│                        │      ├ Title           : net/http: net/http/internal/http2: golang:
│                        │      │                   golang.org/x/net/http2: net/http: Denial of Service via
│                        │      │                   concurrent HPACK encoder modification 
│                        │      ├ Description     : HTTP/2 servers could end up crashing due to inadvertently
│                        │      │                   modifying its HPACK encoder concurrently. This happens
│                        │      │                   because the server modifies the HPACK encoder from two
│                        │      │                   goroutines without synchronization: one uses the encoder to
│                        │      │                    encode a HEADERS frame as part of a response sent to a
│                        │      │                   client and the other modifies the encoder's table size when
│                        │      │                    handling a SETTINGS frame containing
│                        │      │                   SETTINGS_HEADER_TABLE_SIZE that a client sends. A malicious
│                        │      │                    client can repeatedly send a request while changing the
│                        │      │                   header table size to crash the server. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ azure  : 3 
│                        │      │                  ├ bitnami: 3 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ├ rocky  : 3 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97032         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97032                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81867                     
│                        │      │                  https://go.dev/cl/847188                                      
│                        │      │                  https://go.dev/cl/847313                                      
│                        │      │                  https://go.dev/issue/81867                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97032               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6617                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97032               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:06.213Z 
│                        │      ╰ LastModifiedDate: 2026-10-15T16:18:24.967Z 
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e87e147a0a1df6804394a1d59286d58849b058a3d26753b58e0f
│                        │      │                   577824e8b58b 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:57f189bed72b3b53b00084f69ebd60e9afb969e7989b289f4014
│                        │      │                   133f2096fc90 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.58.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.58.0 
│                        │      │                  ╰ UID : b8618c8c268b6e1 
│                        │      ├ InstalledVersion: v0.58.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:04f2ffff2e24ebf051980b4193c55a309bf584e4bec85b175692
│                        │      │                   fc231012392e 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [11] ╭ VulnerabilityID : CVE-2026-111943 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6809
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.10, 1.27.3 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-111943 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:aa52ce8ae9ada3218bc54ce169f73f136f6f9ad6d8e0da24cc5f
│                        │      │                   277d5f122b1e 
│                        │      ├ Title           : crypto/x509: golang: crypto/x509: Man-in-the-middle attacks
│                        │      │                    via untrusted intermediate certificates 
│                        │      ├ Description     : On most platforms, Go uses the given system root
│                        │      │                   certificates. However, in some narrower cases, the system
│                        │      │                   trust stores may not be updated without further action. To
│                        │      │                   defend against the narrower set of cases that may remain
│                        │      │                   affected, a denylist was added in crypto/x509 to return an
│                        │      │                   error when calling Verify with any of the known
│                        │      │                   intermediate certificates that are no longer considered to
│                        │      │                   be trustworthy. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-299
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 3 
│                        │      │                  ╰ rocky      : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I
│                        │      │                  │         │           :H/A:N 
│                        │      │                  │         ╰ V3Score : 6.8 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I
│                        │      │                            │           :H/A:N 
│                        │      │                            ╰ V3Score : 6.8 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  http://www.openwall.com/lists/oss-security/2026/10/20/29      
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98610              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-111943        
│                        │      │                  https://bugzilla.redhat.com/2515815                           
│                        │      │                  https://bugzilla.redhat.com/2515827                           
│                        │      │                  https://bugzilla.redhat.com/2515839                           
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548341                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515827           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56853 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-98610.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98610                 
│                        │      │                  https://github.com/golang/go/issues/82345                     
│                        │      │                  https://go.dev/cl/851047                                      
│                        │      │                  https://go.dev/issue/82345                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/66pojueaQek     
│                        │      │                  https://groups.google.com/g/golang-nuts/c/K22sG2AYnKU         
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-111943.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-98610.html          
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-111943              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6809                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-111943              
│                        │      ├ PublishedDate   : 2026-10-21T01:17:20.797Z 
│                        │      ╰ LastModifiedDate: 2026-10-30T13:18:28.74Z 
│                        ├ [12] ╭ VulnerabilityID : CVE-2026-78667 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6609
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78667 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7770e55121a425b0c82e1a45885d0ec684e7dee96ab77dba8a80
│                        │      │                   164eab189138 
│                        │      ├ Title           : net/http: golang: golang: Denial of Service via crafted
│                        │      │                   HTTP Range headers 
│                        │      ├ Description     : When parsing a Range header containing a large number of
│                        │      │                   small ranges, FileServer(FS), ServeContent, and
│                        │      │                   ServeFile(FS) can consume an excessive amount of CPU. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ├ redhat     : 3 
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98610              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78667         
│                        │      │                  https://bugzilla.redhat.com/2515815                           
│                        │      │                  https://bugzilla.redhat.com/2515827                           
│                        │      │                  https://bugzilla.redhat.com/2515839                           
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548341                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515827           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56853 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-98610.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98610                 
│                        │      │                  https://github.com/golang/go/issues/81858                     
│                        │      │                  https://go.dev/cl/847309                                      
│                        │      │                  https://go.dev/issue/81858                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78667.html              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-98610.html          
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78667               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6609                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78667               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.88Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.69Z 
│                        ├ [13] ╭ VulnerabilityID : CVE-2026-78669 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6611
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78669 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:0adfcfd37c79fbbd25f2a35d4a2aa6372791cde0ecaa375de461
│                        │      │                   b6cc090ddd03 
│                        │      ├ Title           : net/http: net/http/internal/http2: golang.org/x/net/http2:
│                        │      │                   net/http: Denial of Service via excessive HTTP/2 SETTINGS
│                        │      │                   frames 
│                        │      ├ Description     : A malicious HTTP/2 peer can cause excessive CPU consumption
│                        │      │                    in the client or server by opening a large number of
│                        │      │                   streams and then sending many small SETTINGS frames
│                        │      │                   containing SETTINGS_INITIAL_WINDOW_SIZE values. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ├ redhat     : 3 
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98617             
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78669        
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78669               
│                        │      │                  https://bugzilla.redhat.com/2484207                          
│                        │      │                  https://bugzilla.redhat.com/2515815                          
│                        │      │                  https://bugzilla.redhat.com/2515820                          
│                        │      │                  https://bugzilla.redhat.com/2515839                          
│                        │      │                  https://bugzilla.redhat.com/2548344                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2484207          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515820          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-27145
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56860
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-98617.html         
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98617                
│                        │      │                  https://github.com/golang/go/issues/81742                    
│                        │      │                  https://go.dev/cl/847186                                     
│                        │      │                  https://go.dev/cl/847308                                     
│                        │      │                  https://go.dev/issue/81742                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI    
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78669.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-98617.html         
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78669              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6611                         
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1               
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78669              
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9     
│                        │      ├ PublishedDate   : 2026-10-08T23:17:04.01Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.857Z 
│                        ├ [14] ╭ VulnerabilityID : CVE-2026-97031 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6607
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97031 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:2191c491536e4daef13806b56aca9d58fff4c6e46bf18e6f85da
│                        │      │                   09e81f0d020d 
│                        │      ├ Title           : crypto/tls: golang: crypto/tls: Denial of Service via
│                        │      │                   multiple ECH outer extension references 
│                        │      ├ Description     : Multiple ECH outer extension references are not permitted
│                        │      │                   under RFC 9849; previously, a client could send a
│                        │      │                   well-crafted packet that could trigger memory exhaustion in
│                        │      │                    the server process by specifying multiple references. We
│                        │      │                   now reject these as malformed and curb the memory
│                        │      │                   amplification vector as a result. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ├ redhat     : 3 
│                        │      │                  ╰ rocky      : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98610              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97031         
│                        │      │                  https://bugzilla.redhat.com/2515815                           
│                        │      │                  https://bugzilla.redhat.com/2515827                           
│                        │      │                  https://bugzilla.redhat.com/2515839                           
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548341                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515827           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56853 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-98610.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98610                 
│                        │      │                  https://go.dev/cl/847312                                      
│                        │      │                  https://go.dev/issue/81855                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97031.html              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-98610.html          
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97031               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6607                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97031               
│                        │      ├ PublishedDate   : 2026-10-08T23:17:06.037Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T16:35:35.9Z 
│                        ├ [15] ╭ VulnerabilityID : CVE-2026-56866 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6605
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-56866 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e5b6d603effa0d1f86a4c0ead95b80247ef548da59cb09243a2a
│                        │      │                   40e7bfbbe0e9 
│                        │      ├ Title           : net/http: golang: golang: Cross-user response poisoning via
│                        │      │                    desynchronized HTTP CONNECT connections 
│                        │      ├ Description     : When http.Transport sends an HTTP/1 CONNECT request with a
│                        │      │                   non-empty Request.Body, it writes the body directly to the
│                        │      │                   connection without framing after the request headers. If
│                        │      │                   the server rejects the CONNECT request with a non-2xx
│                        │      │                   keep-alive response, Transport returns the connection to
│                        │      │                   the idle pool. Because CONNECT requests do not have a
│                        │      │                   request body, the server may interpret the trailing body
│                        │      │                   bytes as a subsequent pipelined HTTP/1.1 request on the
│                        │      │                   connection, leaving the pooled connection desynchronized
│                        │      │                   and causing the next caller that reuses it to read the
│                        │      │                   response to the injected request. In reverse proxies
│                        │      │                   (including httputil.ReverseProxy) that forward CONNECT
│                        │      │                   requests through a shared Transport, this can lead to
│                        │      │                   cross-user response poisoning. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-444
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ bitnami: 3 
│                        │      │                  ├ photon : 3 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ├ rocky  : 3 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I
│                        │      │                  │         │           :N/A:N 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I
│                        │      │                            │           :L/A:N 
│                        │      │                            ╰ V3Score : 6.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-56866         
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81740                     
│                        │      │                  https://go.dev/cl/847306                                      
│                        │      │                  https://go.dev/issue/81740                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-56866               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6605                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-56866               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:01.62Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T16:35:35.9Z 
│                        ├ [16] ╭ VulnerabilityID : CVE-2026-78659 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6603
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78659 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:85a5b8a1c0d7ea082b6657e8f519a0318a234796e5e7a0b04abe
│                        │      │                   e65631f6fb02 
│                        │      ├ Title           : net/http: golang.org/x/net/http2: golang: net/http: Denial
│                        │      │                   of Service via HTTP/2 trailer header memory exhaustion 
│                        │      ├ Description     : When "Trailer" headers are sent by a client, the HTTP
│                        │      │                   server internally uses the header values to populate the
│                        │      │                   Request.Trailer map passed to the server handler. Because
│                        │      │                   Request.Trailer is a map, each entry incurs memory
│                        │      │                   overhead. For HTTP/2 servers, a malicious client can
│                        │      │                   exploit this by sending a "Trailer" header that declares a
│                        │      │                   large number of fields, causing the server to allocate a
│                        │      │                   disproportionate amount of memory while bypassing
│                        │      │                   Server.MaxHeaderValueCount and Server.MaxHeaderBytes
│                        │      │                   limits. This exploit is not applicable for HTTP/1 servers,
│                        │      │                   which do not support multiplexing a large number of
│                        │      │                   requests over one TCP connection, and whose
│                        │      │                   Server.MaxHeaderBytes are calculated differently. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-405
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78659         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78659                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81857                     
│                        │      │                  https://go.dev/cl/847185                                      
│                        │      │                  https://go.dev/cl/847314                                      
│                        │      │                  https://go.dev/issue/81857                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs     
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78659.html              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-104779.html         
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78659               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6603                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78659               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.27Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T16:35:35.9Z 
│                        ├ [17] ╭ VulnerabilityID : CVE-2026-78660 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6610
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78660 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:b699eb4e5e737342205849b1437b8c35ed40b2f554546735d76d
│                        │      │                   892ae6a41a28 
│                        │      ├ Title           : net/http: golang: golang.org/x/net/http2: net/http: HTTP
│                        │      │                   response smuggling via malformed HTTP/2 framing headers 
│                        │      ├ Description     : Historically, we have been rather lax about malformed
│                        │      │                   framing-related headers in our HTTP/2 implementation, as
│                        │      │                   they cannot interfere with HTTP/2 framing. However, this
│                        │      │                   makes it possible for our HTTP/2 implementation to forward
│                        │      │                   responses containing such headers to an HTTP/1 client when
│                        │      │                   acting as a reverse proxy. If the HTTP/1 client also does
│                        │      │                   not behave strictly enough, this can result in response
│                        │      │                   smuggling. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-444
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ azure      : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 3 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ├ rocky      : 2 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :H/A:N 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :H/A:N 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093             
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:93464             
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78660        
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78660               
│                        │      │                  https://bugzilla.redhat.com/2548334                          
│                        │      │                  https://bugzilla.redhat.com/2548336                          
│                        │      │                  https://bugzilla.redhat.com/2548344                          
│                        │      │                  https://bugzilla.redhat.com/2556068                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2402034          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-11395
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html         
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:93464                
│                        │      │                  https://github.com/golang/go/issues/81115                    
│                        │      │                  https://go.dev/cl/835145                                     
│                        │      │                  https://go.dev/cl/836385                                     
│                        │      │                  https://go.dev/issue/81115                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-78660.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-103499.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78660              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6610                         
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1               
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78660              
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9     
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.51Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.243Z 
│                        ├ [18] ╭ VulnerabilityID : CVE-2026-78663 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6612
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78663 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:84705ad23f68d79bf5eaf6c5fe6a6f225d87594e899502cd24fe
│                        │      │                   e61417d7b6a6 
│                        │      ├ Title           : net/http: net/http/internal/http2: golang:
│                        │      │                   golang.org/x/net/http2: golang: flow control limit bypass
│                        │      │                   via double refund in HTTP/2 server 
│                        │      ├ Description     : The HTTP/2 server can refund connection-level flow control
│                        │      │                   twice for the same data: Once when a client resets a stream
│                        │      │                    (refunding data for any sent-but-unread portion of the
│                        │      │                   stream), and again when a request handler reads the
│                        │      │                   buffered data. A malicious client can exploit this to
│                        │      │                   bypass the configured connection-level flow control limit
│                        │      │                   (MaxReceiveBufferPerConnection). Total buffered data is
│                        │      │                   still limited by the concurrent stream limit and
│                        │      │                   stream-level flow control. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-675
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ azure  : 3 
│                        │      │                  ├ bitnami: 4 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ├ rocky  : 3 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :H/A:H 
│                        │      │                  │         ╰ V3Score : 9.1 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:L 
│                        │      │                            ╰ V3Score : 5.3 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78663         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78663                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81743                     
│                        │      │                  https://go.dev/cl/847187                                      
│                        │      │                  https://go.dev/cl/847310                                      
│                        │      │                  https://go.dev/issue/81743                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78663               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6612                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78663               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:03.647Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:49.42Z 
│                        ├ [19] ╭ VulnerabilityID : CVE-2026-94439 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6613
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-94439 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:9f763928ec91f325fdef9ea5a51f413407f3dfbb19c83e6b723c
│                        │      │                   feac3b55d1dc 
│                        │      ├ Title           : net/http: golang: net/http: HTTP request smuggling via
│                        │      │                   improper handling of HTTP/1 CONNECT responses 
│                        │      ├ Description     : When an HTTP server handler sends a 2xx response to an
│                        │      │                   HTTP/1 CONNECT request and returns without hijacking the
│                        │      │                   connection, the server improperly continues to read and
│                        │      │                   serve requests from the connection. Since a 2xx response to
│                        │      │                    an HTTP/1 CONNECT converts the connection into a tunnel,
│                        │      │                   the server should not treat the connection as continuing to
│                        │      │                    contain HTTP. The impact of this misbehavior is mostly
│                        │      │                   limited to potential request smuggling, where an
│                        │      │                   intermediate proxy considers the data on the connection to
│                        │      │                   be tunneled and the server considers it to be HTTP. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-444
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ bitnami: 3 
│                        │      │                  ├ photon : 3 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ├ rocky  : 3 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I
│                        │      │                  │         │           :N/A:N 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I
│                        │      │                            │           :L/A:N 
│                        │      │                            ╰ V3Score : 6.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-94439         
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81744                     
│                        │      │                  https://go.dev/cl/847311                                      
│                        │      │                  https://go.dev/issue/81744                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-94439               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6613                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-94439               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:04.76Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:50.703Z 
│                        ├ [20] ╭ VulnerabilityID : CVE-2026-94440 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6608
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-94440 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:95da2fc0e0b2e16105d6ebf498f961e4dce41bc57e36ed1fc969
│                        │      │                   d86aa6aeea0a 
│                        │      ├ Title           : net/textproto: mime/multipart: golang: golang: Denial of
│                        │      │                   Service via memory limit bypass in multipart form parsing[
│                        │      │                   m 
│                        │      ├ Description     : Parsing a multipart form can bypass memory limits and read
│                        │      │                   an arbitrarily long line into memory when the remaining
│                        │      │                   limit at the start of a part is less than 400 bytes. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-770
│                        │      ├ VendorSeverity   ╭ alma       : 3 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 3 
│                        │      │                  ├ oracle-oval: 3 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98610              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-94440         
│                        │      │                  https://bugzilla.redhat.com/2515815                           
│                        │      │                  https://bugzilla.redhat.com/2515827                           
│                        │      │                  https://bugzilla.redhat.com/2515839                           
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548341                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515827           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56853 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-98610.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98610                 
│                        │      │                  https://github.com/golang/go/issues/81741                     
│                        │      │                  https://go.dev/cl/847307                                      
│                        │      │                  https://go.dev/issue/81741                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-94440.html              
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-98610.html          
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-94440               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6608                          
│                        │      │                  https://ubuntu.com/security/notices/USN-8935-1                
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-94440               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:04.917Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T17:16:50.907Z 
│                        ├ [21] ╭ VulnerabilityID : CVE-2026-94448 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6599
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-94448 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:3ccfe1de05b36f075f7ceac9e871319a961986ae27a23d7f3cb6
│                        │      │                   1f18306b652f 
│                        │      ├ Title           : html/template: golang: golang: cross-site scripting via
│                        │      │                   consecutive expressions in JavaScript template literals 
│                        │      ├ Description     : When a JavaScript template literal contains consecutive
│                        │      │                   expressions, the context tracking state was not properly
│                        │      │                   reset upon entering a new expression. We now ensure that
│                        │      │                   template-literal expression entries correctly reset context
│                        │      │                    variables so all subsequent regular expression literals
│                        │      │                   are accurately recognized and escaped. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ bitnami: 2 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ╰ rocky  : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I
│                        │      │                  │         │           :L/A:N 
│                        │      │                  │         ╰ V3Score : 6.1 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I
│                        │      │                            │           :L/A:N 
│                        │      │                            ╰ V3Score : 6.1 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-94448         
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://go.dev/cl/839866                                      
│                        │      │                  https://go.dev/issue/81821                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-94448               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6599                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-94448               
│                        │      ├ PublishedDate   : 2026-10-08T23:17:05.3Z 
│                        │      ╰ LastModifiedDate: 2026-10-15T16:18:24.327Z 
│                        ├ [22] ╭ VulnerabilityID : CVE-2026-97030 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6600
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97030 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8c44ff82ee5b3db1b939bb104cb0204151994c0a01b5eea10c3f
│                        │      │                   1179289cf1ed 
│                        │      ├ Title           : html/template: golang: html/template: Cross-site scripting
│                        │      │                   via improper escaping of yield keyword 
│                        │      ├ Description     : A trusted template author may have previously written a
│                        │      │                   valid template wherein the use of the 'yield' keyword would
│                        │      │                    not be correctly escaped. We now ensure that valid keyword
│                        │      │                    uses are escaped and non-keyword uses are not escaped. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ bitnami: 2 
│                        │      │                  ├ photon : 2 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ╰ rocky  : 3 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I
│                        │      │                  │         │           :L/A:N 
│                        │      │                  │         ╰ V3Score : 6.1 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I
│                        │      │                            │           :L/A:N 
│                        │      │                            ╰ V3Score : 6.1 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97030         
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://go.dev/cl/840925                                      
│                        │      │                  https://go.dev/issue/81823                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97030               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6600                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97030               
│                        │      ├ PublishedDate   : 2026-10-08T23:17:05.91Z 
│                        │      ╰ LastModifiedDate: 2026-10-15T16:18:24.817Z 
│                        ├ [23] ╭ VulnerabilityID : CVE-2026-97032 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6617
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97032 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:090709af84baea3f096041290ab604aec0ea4b92f33d1808a95f
│                        │      │                   b3af35f025dc 
│                        │      ├ Title           : net/http: net/http/internal/http2: golang:
│                        │      │                   golang.org/x/net/http2: net/http: Denial of Service via
│                        │      │                   concurrent HPACK encoder modification 
│                        │      ├ Description     : HTTP/2 servers could end up crashing due to inadvertently
│                        │      │                   modifying its HPACK encoder concurrently. This happens
│                        │      │                   because the server modifies the HPACK encoder from two
│                        │      │                   goroutines without synchronization: one uses the encoder to
│                        │      │                    encode a HEADERS frame as part of a response sent to a
│                        │      │                   client and the other modifies the encoder's table size when
│                        │      │                    handling a SETTINGS frame containing
│                        │      │                   SETTINGS_HEADER_TABLE_SIZE that a client sends. A malicious
│                        │      │                    client can repeatedly send a request while changing the
│                        │      │                   header table size to crash the server. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      ├ VendorSeverity   ╭ alma   : 3 
│                        │      │                  ├ amazon : 3 
│                        │      │                  ├ azure  : 3 
│                        │      │                  ├ bitnami: 3 
│                        │      │                  ├ redhat : 2 
│                        │      │                  ├ rocky  : 3 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86093              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97032         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97032                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548334           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548335           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548337           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548338           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548339           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548340           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548341           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548342           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548343           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548345           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548346           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548347           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56866 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78659 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78660 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78663 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78667 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94439 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94440 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94444 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94447 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-94448 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97030 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97032 
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-86093.html          
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86093                 
│                        │      │                  https://github.com/golang/go/issues/81867                     
│                        │      │                  https://go.dev/cl/847188                                      
│                        │      │                  https://go.dev/cl/847313                                      
│                        │      │                  https://go.dev/issue/81867                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://groups.google.com/g/golang-announce/c/ZPwCyRUuGBs     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97032               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6617                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97032               
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9      
│                        │      ├ PublishedDate   : 2026-10-08T23:17:06.213Z 
│                        │      ╰ LastModifiedDate: 2026-10-15T16:18:24.967Z 
│                        ├ [24] ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7d6d692218bc2fc3fb9bf0bac9b6e0ddd6131fd2d2569124fc9d
│                        │      │                   8d5b90be077e 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [25] ╭ VulnerabilityID : CVE-2026-56857 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6604
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.9, 1.27.2 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-56857 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8a5c1e6dd1857c8f9b456a8aa4ec41185bdbb88957fdd128872f
│                        │      │                   9ed3d50fbd69 
│                        │      ├ Title           : os: golang: golang: Directory traversal via Windows
│                        │      │                   junction handling 
│                        │      ├ Description     : On Windows, when the target of Root.Mkdir or Root.MkdirAll
│                        │      │                   is a junction pointing to an empty location, the operation
│                        │      │                   can create a directory at the junction target even when
│                        │      │                   that target is located outside the root. This only applies
│                        │      │                   to operations where the last path component is a junction
│                        │      │                   (path/to/junction, but not path/junction/target). 
│                        │      ├ Severity        : LOW 
│                        │      ├ CweIDs                   
│                        │      │                  ────────
│                        │      │                  CWE-1386
│                        │      ├ VendorSeverity   ╭ bitnami: 4 
│                        │      │                  ├ photon : 4 
│                        │      │                  ├ redhat : 1 
│                        │      │                  ╰ ubuntu : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I
│                        │      │                  │         │           :H/A:H 
│                        │      │                  │         ╰ V3Score : 9.8 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I
│                        │      │                            │           :L/A:N 
│                        │      │                            ╰ V3Score : 3.3 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-56857    
│                        │      │                  https://github.com/golang/go/issues/81739                
│                        │      │                  https://go.dev/cl/847305                                 
│                        │      │                  https://go.dev/issue/81739                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-56857          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6604                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-56857          
│                        │      │                  https://www.openwall.com/lists/oss-security/2026/10/08/9 
│                        │      ├ PublishedDate   : 2026-10-08T23:17:01.487Z 
│                        │      ╰ LastModifiedDate: 2026-10-09T16:35:35.9Z 
│                        ├ [26] ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a8ff17ce3f28d046f3e334807ea77fc69cc6618c54d8f96c4568
│                        │      │                   db2a9b37691a 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [27] ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:9096dc74a8ac5b15cc3ecb22e825c5890903c4d01f4d6d0a3b62
│                        │      │                   417e3caaa35c 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [28] ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c98d80b99b308a356c847c81a97fde8d1e6182d40fd9eaeb88d1
│                        │      │                   f044ef2e4fe6 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [29] ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:dc84884a55bcc8dcf7a80a9f2ea9ada0f478793d502d81eb03b0
│                        │      │                   b330b8c42f95 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [30] ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.26.7 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                        │      │                  ╰ UID : e8c72f6b323f774f 
│                        │      ├ InstalledVersion: v1.26.7 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:28a24dbc8d5cf5440b2737967760070fcaaaa52aedd17b9bcc00
│                        │      │                   d262e6ddf683 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [31] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.26.7 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                               │                  ╰ UID : e8c72f6b323f774f 
│                               ├ InstalledVersion: v1.26.7 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:4d078bad330e094db6f76b96f1879f3a9680eb87390c5596005d
│                               │                   ef78f9d9606d 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
├ [16] ╭ Target         : usr/share/grafana/data/plugins-bundled/opentsdb/gpx_grafana-opentsdb-datasource_linux
│      │                  _amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 3500839ab6fc2b9f 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:bfd0622f25e6dac1543214dedf07d76561934d1ad9070ff9b352
│                        │      │                   013ad38d9b1a 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 3500839ab6fc2b9f 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:1f6df07a30d684125119c9a491bfb1317f76b0b4ffd3eb01bc34
│                        │      │                   db756386143f 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://go.dev/issue/82622                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 3500839ab6fc2b9f 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d93517de23e788817dbc5051ba9145961af5baaae28cd48cd44f
│                        │      │                   0a679b9a68b5 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : 3500839ab6fc2b9f 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:0f704a3dfd69abe3587fa438288f19f0fa2dc58916ce6843eb3e
│                        │      │                   c9c43e8ce759 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8bc8368cfc18eb6526743bd992d0278644fe13b33ed5eed9852c
│                        │      │                   beb5b29c7b9c 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:182fed63a7170699306df206de007777030cc86d7c517522475c
│                        │      │                   6867c673e8b9 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:549bc81f769f2ea7522c8396ab2b42d56811b860e54cac7c3ec7
│                        │      │                   44092814ca7a 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97048 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7037
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:dc3ea1b2933723f65379badc697f0e97967964042cbc1977f296
│                        │      │                   598cb074de80 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                    
│                        │                         ─────────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                     
│                        │                         https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI    
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                         
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97049 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7039
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.12, 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:f0d68eadbbfcfd7d9bb5667a395c679c8e3d2f72bcb13cabd561
│                        │      │                   07acc9a4ca0f 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97050 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7038
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 52c09fc8b7fb6f6f 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.27.5 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:f00d19d37dd58f2c4f1b135c598194b6397e743a51581a632477
│                        │      │                   61c84fad7ff8 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [10] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 52c09fc8b7fb6f6f 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:71c686478c4f55660a9fab2e3a97dc508c092be95aa0a012ef4a
│                               │                   9c6c25a02d17 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:efadca53bc2f821f66549a5ccc6adb2655cb71fb0208de81c3f3a
│                        │     │                   8b7d14faaf7 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fe965b994636e933378de093b887d9690941900455d9ee02f1c6b
│                        │     │                   f733dc287e7 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97054 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6859
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : ce4af04ba0ce8c57 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e996ad8889853b0554473e2a5cce2e3dac2927fc6c9282afa47c1
│                        │     │                   0925e5f8604 
│                        │     ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │     │                   condition when handling oversized HTTP/1 requests 
│                        │     ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                        │     │                    "Connection: close" header is automatically set without
│                        │     │                   synchronization, which might race with another header being
│                        │     │                   set explicitly in the server handler. As a result, an HTTP/1
│                        │     │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                        │     │                   crash due to runtime panic if its handler reads the request
│                        │     │                   body concurrently with writing the response header. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-362
│                        │     │                  CWE-820
│                        │     ├ VendorSeverity   ╭ alma       : 2 
│                        │     │                  ├ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ├ oracle-oval: 2 
│                        │     │                  ├ photon     : 2 
│                        │     │                  ├ redhat     : 2 
│                        │     │                  ╰ rocky      : 2 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 5.9 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │     │                  https://bugzilla.redhat.com/2571442                          
│                        │     │                  https://bugzilla.redhat.com/2571443                          
│                        │     │                  https://bugzilla.redhat.com/2571444                          
│                        │     │                  https://bugzilla.redhat.com/2571445                          
│                        │     │                  https://bugzilla.redhat.com/2571446                          
│                        │     │                  https://bugzilla.redhat.com/2571447                          
│                        │     │                  https://bugzilla.redhat.com/2571448                          
│                        │     │                  https://bugzilla.redhat.com/2571449                          
│                        │     │                  https://bugzilla.redhat.com/2571450                          
│                        │     │                  https://bugzilla.redhat.com/2571451                          
│                        │     │                  https://bugzilla.redhat.com/2571452                          
│                        │     │                  https://bugzilla.redhat.com/2571453                          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │     │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │     │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │     │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │     │                  https://go.dev/cl/862185                                     
│                        │     │                  https://go.dev/issue/82563                                   
│                        │     │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │     ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │     ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9cd340d5bdcd3594633377b7ce721f6c7d2d6aea0ae7beb3e4da2
│                        │     │                   8b81b58b219 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bc7b4a497cace5bebbff5de0d3cc18b1c63448ddd792118170a17
│                        │     │                   21d6b7ed6bf 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c544b893d36ee21956d3e78536b157bf464aac1c7b5e11eb67019
│                        │     │                   1d18d36189c 
│                        │     ├ Title           : [all: avoid excessive allocations in MIME media type decoding] 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870223                                 
│                        │                        https://go.dev/issue/83243                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e8fc6e9be23b3d4561373447a69d5cafb0dc69e994a8c1d0a2f70
│                        │     │                   16357386846 
│                        │     ├ Title           : [mime/multipart: don't pin a large content-disposition header] 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870224                                 
│                        │                        https://go.dev/issue/83244                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3bdb3092b2e927353a0242382c82832fdb4a577dc244dfdff5448
│                        │     │                   d520e364a99 
│                        │     ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │     │                   decoding in encoding/json 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870225                                 
│                        │                        https://go.dev/cl/871243                                 
│                        │                        https://go.dev/issue/83251                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [8] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : ce4af04ba0ce8c57 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:fcb506ec8afa61c451e7c7cebb994b1b3942a6fdbbd694792d0f3
│                              │                   a138adf6cc6 
│                              ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : UNKNOWN 
│                              ╰ References                                                                
│                                                 ─────────────────────────────────────────────────────────
│                                                 https://go.dev/cl/865664                                 
│                                                 https://go.dev/cl/865947                                 
│                                                 https://go.dev/cl/867325                                 
│                                                 https://go.dev/issue/83349                               
│                                                 https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                 https://pkg.go.dev/vuln/GO-2026-7049                     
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fd5b128cf01494f5644536b84105583d7a5b177a0356887ec5023
│                        │     │                   7c5e75f635a 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9ed6dd2f6ade885578fd8242275d82f6a287e4b5da62deaed799c
│                        │     │                   c8cdfd21442 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:adbb2c1cc590aff0806abe438aa61f492d67ac48b1af0783d559a
│                        │     │                   ad42f2c1604 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97054 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6859
│                        │     ├ PkgID           : stdlib@v1.27.3 
│                        │     ├ PkgName         : stdlib 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │     │                  ╰ UID : f0c39c3481aefdd7 
│                        │     ├ InstalledVersion: v1.27.3 
│                        │     ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:efab09efcdf8a466d5f126cf26d4385e70eb20271dbe51c6daed0
│                        │     │                   77bf0d6b988 
│                        │     ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │     │                   condition when handling oversized HTTP/1 requests 
│                        │     ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
│                        │     │                    "Connection: close" header is automatically set without
│                        │     │                   synchronization, which might race with another header being
│                        │     │                   set explicitly in the server handler. As a result, an HTTP/1
│                        │     │                    server that utilizes MaxBytesReader or MaxBytesHandler can
│                        │     │                   crash due to runtime panic if its handler reads the request
│                        │     │                   body concurrently with writing the response header. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-362
│                        │     │                  CWE-820
│                        │     ├ VendorSeverity   ╭ alma       : 2 
│                        │     │                  ├ amazon     : 3 
│                        │     │                  ├ bitnami    : 2 
│                        │     │                  ├ oracle-oval: 2 
│                        │     │                  ├ photon     : 2 
│                        │     │                  ├ redhat     : 2 
│                        │     │                  ╰ rocky      : 2 
│                        │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                  │         │           N/A:H 
│                        │     │                  │         ╰ V3Score : 5.9 
│                        │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
│                        │     │                            │           N/A:H 
│                        │     │                            ╰ V3Score : 5.9 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │     │                  https://bugzilla.redhat.com/2571442                          
│                        │     │                  https://bugzilla.redhat.com/2571443                          
│                        │     │                  https://bugzilla.redhat.com/2571444                          
│                        │     │                  https://bugzilla.redhat.com/2571445                          
│                        │     │                  https://bugzilla.redhat.com/2571446                          
│                        │     │                  https://bugzilla.redhat.com/2571447                          
│                        │     │                  https://bugzilla.redhat.com/2571448                          
│                        │     │                  https://bugzilla.redhat.com/2571449                          
│                        │     │                  https://bugzilla.redhat.com/2571450                          
│                        │     │                  https://bugzilla.redhat.com/2571451                          
│                        │     │                  https://bugzilla.redhat.com/2571452                          
│                        │     │                  https://bugzilla.redhat.com/2571453                          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │     │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │     │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │     │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │     │                  https://go.dev/cl/862185                                     
│                        │     │                  https://go.dev/issue/82563                                   
│                        │     │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │     │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │     │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │     ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │     ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:c9fd4fee9e799c8c1acd565603a77070ff2b5533992b598fa31a2
│                        │     │                   3fd282f8a3d 
│                        │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │     │                   processing] 
│                        │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │     │                   maximum size of DNS labels, resulting in potential excessive
│                        │     │                    CPU consumption while processing a long, invalid hostname.
│                        │     │                   IDNA processing now checks the length of labels for validity
│                        │     │                    before conversion. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                        https://go.dev/cl/851666                                 
│                        │                        https://go.dev/cl/851765                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/cl/868822                                 
│                        │                        https://go.dev/issue/82374                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4b3d82e0efa3bdddf5edcf1c301b57537dc0e931499549bf03573
│                        │     │                   40986ef5ff8 
│                        │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │     ├ Description     : A malicious backend returning a very large number of
│                        │     │                   trailers could cause excessive consumption in ReverseProxy,
│                        │     │                   due to inefficient trailer deduplication in the net/http
│                        │     │                   server. The server now handles deduplication of large
│                        │     │                   numbers of trailers more efficiently. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                        https://go.dev/cl/862201                                 
│                        │                        https://go.dev/cl/868107                                 
│                        │                        https://go.dev/cl/868481                                 
│                        │                        https://go.dev/cl/868821                                 
│                        │                        https://go.dev/issue/82948                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [6] ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4323c5f3574af8fee57ee9f3802e74c74055603872d85b146dcd1
│                        │     │                   9153007b3ce 
│                        │     ├ Title           : [all: avoid excessive allocations in MIME media type decoding] 
│                        │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │     │                   header could cause excessive allocations in parsing, by
│                        │     │                   including large numbers of unused RFC 2231 continuation
│                        │     │                   parameters. This affects net/http.Request form parsing,
│                        │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
│                        │     │                   m 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870223                                 
│                        │                        https://go.dev/issue/83243                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [7] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2cf3193cc2acb36581c001f3fb914ceb80c9456754229fb82ae5d
│                        │     │                   c7ab8e39296 
│                        │     ├ Title           : [mime/multipart: don't pin a large content-disposition header] 
│                        │     ├ Description     : A Content-Disposition header containing a small field and/or
│                        │     │                    file name in a long header value (filled with spaces or
│                        │     │                   other parameters) pinned the entire header in memory while
│                        │     │                   only counting the field and file name against parsing
│                        │     │                   limits. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870224                                 
│                        │                        https://go.dev/issue/83244                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [8] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:01f8b628ccd455f9e656d3942ae937659ac3dd2adcf81fc42cf8c
│                        │     │                   3395c3d30b4 
│                        │     ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │     │                   decoding in encoding/json 
│                        │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │     │                   (always set by encoding/json, off by default in
│                        │     │                   encoding/json/v2), a malicious input could cause decoding to
│                        │     │                    construct a large number of error values, leading to CPU
│                        │     │                   and/or memory consumption disproportionate to the input
│                        │     │                   size. 
│                        │     ├ Severity        : UNKNOWN 
│                        │     ╰ References                                                                
│                        │                        ─────────────────────────────────────────────────────────
│                        │                        https://go.dev/cl/870225                                 
│                        │                        https://go.dev/cl/871243                                 
│                        │                        https://go.dev/issue/83251                               
│                        │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                        https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [9] ╭ VulnerabilityID : CVE-2026-97053 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-7049
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : f0c39c3481aefdd7 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.12, 1.27.5 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:800bd24140ca43a8f0e4b3b0f24de848b00b69c213d9a1861b8fb
│                              │                   932fb7fac55 
│                              ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                              ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                              │                   the content of HTTPS requests sent by a net/http client. If
│                              │                   the client is configured to use an https:// proxy, and the
│                              │                   client sends an unencrypted HTTP request to some target host
│                              │                    via the proxy, the encrypted connection to the proxy was
│                              │                   improperly placed in the client connection pool under the
│                              │                   address of the target host. A subsequent encrypted HTTPS
│                              │                   request to that target would then be sent directly to the
│                              │                   proxy. 
│                              ├ Severity        : UNKNOWN 
│                              ╰ References                                                                
│                                                 ─────────────────────────────────────────────────────────
│                                                 https://go.dev/cl/865664                                 
│                                                 https://go.dev/cl/865947                                 
│                                                 https://go.dev/cl/867325                                 
│                                                 https://go.dev/issue/83349                               
│                                                 https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                 https://pkg.go.dev/vuln/GO-2026-7049                     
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-21728 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:2764533b73507e0bd3de566394fc90e3c57b9b5ae7a471c7279b
│                        │      │                   f289ba5b7333 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-28377 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:480d59afb2e0c196c3a8267efda30747cecd9ecad107912bad2a
│                        │      │                   29d502531054 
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
│                        ├ [2]  ╭ VulnerabilityID : CVE-2026-78661 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6860
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : ab91f6d2a07bfbae 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:560c34fff8a00904282181b049581c03faccf7396bbd504f6f72
│                        │      │                   05d7c1d4e034 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │      │                   Service via crafted HTML input 
│                        │      ├ Description     : When coalescing adjacent text nodes in addText and
│                        │      │                   fosterParent, appending to an existing TextNode's Data via
│                        │      │                   string concatenation (n.Data += text) reallocated and
│                        │      │                   copied the accumulated string on every token. Inputs
│                        │      │                   containing many short text runs separated by ignored end
│                        │      │                   tags (such as "a</x>") caused O(n^2) allocations and byte
│                        │      │                   copies. Accumulate coalesced text in per-node byte slices
│                        │      │                   during parsing and materialize Data strings once at the end
│                        │      │                    of parse. 
│                        │      ├ Severity        : HIGH 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-407
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 3 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:
│                        │      │                           │           N/A:H 
│                        │      │                           ╰ V3Score : 7.5 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │      │                  https://go.dev/cl/849365                                 
│                        │      │                  https://go.dev/issue/82224                               
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │      ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [3]  ╭ VulnerabilityID : CVE-2026-97045 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6866
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : ab91f6d2a07bfbae 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.62.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:6a8c8c12ec90f299ac111e0dc2bffd45ababde1e534c368829f9
│                        │      │                   66693c9d1234 
│                        │      ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │      │                   Scripting via improper namespace handling during HTML
│                        │      │                   rendering 
│                        │      ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │      │                    stopped at the nearest foreign ancestor once an HTML
│                        │      │                   integration point was found. However, that integration
│                        │      │                   point may itself be a descendant of an element that was
│                        │      │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │      │                   or <malignmark> fostered under <mtext>), causing a parser
│                        │      │                   to resolve the subtree in a different foreign namespace
│                        │      │                   upon re-parsing the rendered output. Continue walking the
│                        │      │                   full ancestor chain and verify that every transition from a
│                        │      │                    non-empty namespace occurs at an HTML integration point
│                        │      │                   before emitting literal text. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                 
│                        │      │                  ──────
│                        │      │                  CWE-79
│                        │      ├ VendorSeverity   ╭ amazon: 3 
│                        │      │                  ├ azure : 2 
│                        │      │                  ╰ redhat: 2 
│                        │      ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:
│                        │      │                           │           L/A:N 
│                        │      │                           ╰ V3Score : 6.1 
│                        │      ├ References                                                                
│                        │      │                  ─────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │      │                  https://go.dev/cl/855121                                 
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452      
│                        │      │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │      ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │      ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ├ [4]  ╭ VulnerabilityID : CVE-2026-97044 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7051
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : ab91f6d2a07bfbae 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:e2359bfbb52858e09b10feb93592d45d493aeb6e149844ca8802
│                        │      │                   f6614de58c53 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [5]  ╭ VulnerabilityID : CVE-2026-97047 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-7052
│                        │      ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │      ├ PkgName         : golang.org/x/net 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │      │                  ╰ UID : ab91f6d2a07bfbae 
│                        │      ├ InstalledVersion: v0.61.0 
│                        │      ├ FixedVersion    : 0.64.0 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:d3c855aacbe62b11dec85ed0aadd053417705a19aae357b9bf11
│                        │      │                   83ef1f390e48 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [6]  ╭ VulnerabilityID : CVE-2026-97054 
│                        │      ├ VendorIDs                    
│                        │      │                  ────────────
│                        │      │                  GO-2026-6859
│                        │      ├ PkgID           : stdlib@v1.27.3 
│                        │      ├ PkgName         : stdlib 
│                        │      ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                        │      │                  ╰ UID : 227ea72f486f7562 
│                        │      ├ InstalledVersion: v1.27.3 
│                        │      ├ FixedVersion    : 1.26.11, 1.27.4 
│                        │      ├ Status          : fixed 
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:c4a21a92bcb16454acd22a4111134b9defa49e4e33fcc27678ec
│                        │      │                   159fc55fc442 
│                        │      ├ Title           : net/http: golang: net/http: Denial of Service via race
│                        │      │                   condition when handling oversized HTTP/1 requests 
│                        │      ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is
│                        │      │                   exceeded, "Connection: close" header is automatically set
│                        │      │                   without synchronization, which might race with another
│                        │      │                   header being set explicitly in the server handler. As a
│                        │      │                   result, an HTTP/1 server that utilizes MaxBytesReader or
│                        │      │                   MaxBytesHandler can crash due to runtime panic if its
│                        │      │                   handler reads the request body concurrently with writing
│                        │      │                   the response header. 
│                        │      ├ Severity        : MEDIUM 
│                        │      ├ CweIDs                  
│                        │      │                  ───────
│                        │      │                  CWE-362
│                        │      │                  CWE-820
│                        │      ├ VendorSeverity   ╭ alma       : 2 
│                        │      │                  ├ amazon     : 3 
│                        │      │                  ├ bitnami    : 2 
│                        │      │                  ├ oracle-oval: 2 
│                        │      │                  ├ photon     : 2 
│                        │      │                  ├ redhat     : 2 
│                        │      │                  ╰ rocky      : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :N/A:H 
│                        │      │                  │         ╰ V3Score : 5.9 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :N/A:H 
│                        │      │                            ╰ V3Score : 5.9 
│                        │      ├ References                                                                    
│                        │      │                  ─────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102587            
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97054        
│                        │      │                  https://bugzilla.redhat.com/2571442                          
│                        │      │                  https://bugzilla.redhat.com/2571443                          
│                        │      │                  https://bugzilla.redhat.com/2571444                          
│                        │      │                  https://bugzilla.redhat.com/2571445                          
│                        │      │                  https://bugzilla.redhat.com/2571446                          
│                        │      │                  https://bugzilla.redhat.com/2571447                          
│                        │      │                  https://bugzilla.redhat.com/2571448                          
│                        │      │                  https://bugzilla.redhat.com/2571449                          
│                        │      │                  https://bugzilla.redhat.com/2571450                          
│                        │      │                  https://bugzilla.redhat.com/2571451                          
│                        │      │                  https://bugzilla.redhat.com/2571452                          
│                        │      │                  https://bugzilla.redhat.com/2571453                          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
│                        │      │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102587               
│                        │      │                  https://go.dev/cl/862185                                     
│                        │      │                  https://go.dev/issue/82563                                   
│                        │      │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
│                        │      │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
│                        │      │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6859                         
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
│                        │      ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
│                        │      ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
│                        ├ [7]  ╭ VulnerabilityID : CVE-2026-97044 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:03ff486289099d51557488c21a1fd345dce2440074fe5381c7d3
│                        │      │                   bf35c73bf7d8 
│                        │      ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
│                        │      │                   processing] 
│                        │      ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
│                        │      │                   maximum size of DNS labels, resulting in potential
│                        │      │                   excessive CPU consumption while processing a long, invalid
│                        │      │                   hostname. IDNA processing now checks the length of labels
│                        │      │                   for validity before conversion. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97044           
│                        │                         https://go.dev/cl/851666                                 
│                        │                         https://go.dev/cl/851765                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/cl/868822                                 
│                        │                         https://go.dev/issue/82374                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7051                     
│                        ├ [8]  ╭ VulnerabilityID : CVE-2026-97047 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:900aa2d8d8bcde1aed3b099289063afd2178e23259a07ac1c955
│                        │      │                   f821f64391f3 
│                        │      ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
│                        │      ├ Description     : A malicious backend returning a very large number of
│                        │      │                   trailers could cause excessive consumption in ReverseProxy,
│                        │      │                    due to inefficient trailer deduplication in the net/http
│                        │      │                   server. The server now handles deduplication of large
│                        │      │                   numbers of trailers more efficiently. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://advisory.echohq.com/cve/CVE-2026-97047           
│                        │                         https://go.dev/cl/862201                                 
│                        │                         https://go.dev/cl/868107                                 
│                        │                         https://go.dev/cl/868481                                 
│                        │                         https://go.dev/cl/868821                                 
│                        │                         https://go.dev/issue/82948                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7052                     
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-97048 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:27fcc3552b2c686da95825571912954699cdab7da777480be8d9
│                        │      │                   db8ae930848e 
│                        │      ├ Title           : [all: avoid excessive allocations in MIME media type
│                        │      │                   decoding] 
│                        │      ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
│                        │      │                   header could cause excessive allocations in parsing, by
│                        │      │                   including large numbers of unused RFC 2231 continuation
│                        │      │                   parameters. This affects net/http.Request form parsing,
│                        │      │                   net/http/httputil.ReverseProxy, and
│                        │      │                   mime/multipart.Reader. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870223                                 
│                        │                         https://go.dev/issue/83243                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7037                     
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-97049 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:cb17bff69a3686665bd6b0b4a2d79dc7c3baed984797e9689746
│                        │      │                   fd9f3ac034af 
│                        │      ├ Title           : [mime/multipart: don't pin a large content-disposition
│                        │      │                   header] 
│                        │      ├ Description     : A Content-Disposition header containing a small field
│                        │      │                   and/or file name in a long header value (filled with spaces
│                        │      │                    or other parameters) pinned the entire header in memory
│                        │      │                   while only counting the field and file name against parsing
│                        │      │                    limits. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870224                                 
│                        │                         https://go.dev/issue/83244                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7039                     
│                        ├ [11] ╭ VulnerabilityID : CVE-2026-97050 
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
│                        │      ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                        │      │                  │         4737467bc7e09a56dd958 
│                        │      │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                        │      │                            38dec681445f968223609 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:3c701f005be25ab5f86c0914947a0e0a8aab677d7498bd92e8fd
│                        │      │                   abe080177b7a 
│                        │      ├ Title           : Excessive memory consumption from unused JSON errors in
│                        │      │                   decoding in encoding/json 
│                        │      ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
│                        │      │                    (always set by encoding/json, off by default in
│                        │      │                   encoding/json/v2), a malicious input could cause decoding
│                        │      │                   to construct a large number of error values, leading to CPU
│                        │      │                    and/or memory consumption disproportionate to the input
│                        │      │                   size. 
│                        │      ├ Severity        : UNKNOWN 
│                        │      ╰ References                                                                
│                        │                         ─────────────────────────────────────────────────────────
│                        │                         https://go.dev/cl/870225                                 
│                        │                         https://go.dev/cl/871243                                 
│                        │                         https://go.dev/issue/83251                               
│                        │                         https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                        │                         https://pkg.go.dev/vuln/GO-2026-7038                     
│                        ╰ [12] ╭ VulnerabilityID : CVE-2026-97053 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-7049
│                               ├ PkgID           : stdlib@v1.27.3 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                               │                  ╰ UID : 227ea72f486f7562 
│                               ├ InstalledVersion: v1.27.3 
│                               ├ FixedVersion    : 1.26.12, 1.27.5 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:9764a744475a612df8732a575de45185942a98c6ab8a2b02b0bb
│                               │                   2453e2157534 
│                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
│                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
│                               │                   the content of HTTPS requests sent by a net/http client. If
│                               │                    the client is configured to use an https:// proxy, and the
│                               │                    client sends an unencrypted HTTP request to some target
│                               │                   host via the proxy, the encrypted connection to the proxy
│                               │                   was improperly placed in the client connection pool under
│                               │                   the address of the target host. A subsequent encrypted
│                               │                   HTTPS request to that target would then be sent directly to
│                               │                    the proxy. 
│                               ├ Severity        : UNKNOWN 
│                               ╰ References                                                                
│                                                  ─────────────────────────────────────────────────────────
│                                                  https://go.dev/cl/865664                                 
│                                                  https://go.dev/cl/865947                                 
│                                                  https://go.dev/cl/867325                                 
│                                                  https://go.dev/issue/83349                               
│                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
│                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:d9b7fa0fb091bf51cefde924c513a2535e02378eb7d6bab263092
                         │     │                   cce17000b16 
                         │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
                         │     │                   processing] 
                         │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
                         │     │                   maximum size of DNS labels, resulting in potential excessive
                         │     │                    CPU consumption while processing a long, invalid hostname.
                         │     │                   IDNA processing now checks the length of labels for validity
                         │     │                    before conversion. 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://advisory.echohq.com/cve/CVE-2026-97044           
                         │                        https://go.dev/cl/851666                                 
                         │                        https://go.dev/cl/851765                                 
                         │                        https://go.dev/cl/868821                                 
                         │                        https://go.dev/cl/868822                                 
                         │                        https://go.dev/issue/82374                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7051                     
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:f23c8b6a6a9c2d58733fa74e4998d0a3f991fb1ffd1148ec7c908
                         │     │                   f6c0125c97e 
                         │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
                         │     ├ Description     : A malicious backend returning a very large number of
                         │     │                   trailers could cause excessive consumption in ReverseProxy,
                         │     │                   due to inefficient trailer deduplication in the net/http
                         │     │                   server. The server now handles deduplication of large
                         │     │                   numbers of trailers more efficiently. 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://advisory.echohq.com/cve/CVE-2026-97047           
                         │                        https://go.dev/cl/862201                                 
                         │                        https://go.dev/cl/868107                                 
                         │                        https://go.dev/cl/868481                                 
                         │                        https://go.dev/cl/868821                                 
                         │                        https://go.dev/issue/82948                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7052                     
                         ├ [2] ╭ VulnerabilityID : CVE-2026-97054 
                         │     ├ VendorIDs                    
                         │     │                  ────────────
                         │     │                  GO-2026-6859
                         │     ├ PkgID           : stdlib@v1.27.3 
                         │     ├ PkgName         : stdlib 
                         │     ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                         │     │                  ╰ UID : 7182452de0c4fa6 
                         │     ├ InstalledVersion: v1.27.3 
                         │     ├ FixedVersion    : 1.26.11, 1.27.4 
                         │     ├ Status          : fixed 
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:0f187a2b3924ba07fa27a6e3b45978d5deed9e211a8af71b30c4e
                         │     │                   29697613dbc 
                         │     ├ Title           : net/http: golang: net/http: Denial of Service via race
                         │     │                   condition when handling oversized HTTP/1 requests 
                         │     ├ Description     : For HTTP/1 servers, when MaxBytesReader's limit is exceeded,
                         │     │                    "Connection: close" header is automatically set without
                         │     │                   synchronization, which might race with another header being
                         │     │                   set explicitly in the server handler. As a result, an HTTP/1
                         │     │                    server that utilizes MaxBytesReader or MaxBytesHandler can
                         │     │                   crash due to runtime panic if its handler reads the request
                         │     │                   body concurrently with writing the response header. 
                         │     ├ Severity        : MEDIUM 
                         │     ├ CweIDs                  
                         │     │                  ───────
                         │     │                  CWE-362
                         │     │                  CWE-820
                         │     ├ VendorSeverity   ╭ alma       : 2 
                         │     │                  ├ amazon     : 3 
                         │     │                  ├ bitnami    : 2 
                         │     │                  ├ oracle-oval: 2 
                         │     │                  ├ photon     : 2 
                         │     │                  ├ redhat     : 2 
                         │     │                  ╰ rocky      : 2 
                         │     ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
                         │     │                  │         │           N/A:H 
                         │     │                  │         ╰ V3Score : 5.9 
                         │     │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:
                         │     │                            │           N/A:H 
                         │     │                            ╰ V3Score : 5.9 
                         │     ├ References                                                                    
                         │     │                  ─────────────────────────────────────────────────────────────
                         │     │                  https://access.redhat.com/errata/RHSA-2026:102587            
                         │     │                  https://access.redhat.com/security/cve/CVE-2026-97054        
                         │     │                  https://bugzilla.redhat.com/2571442                          
                         │     │                  https://bugzilla.redhat.com/2571443                          
                         │     │                  https://bugzilla.redhat.com/2571444                          
                         │     │                  https://bugzilla.redhat.com/2571445                          
                         │     │                  https://bugzilla.redhat.com/2571446                          
                         │     │                  https://bugzilla.redhat.com/2571447                          
                         │     │                  https://bugzilla.redhat.com/2571448                          
                         │     │                  https://bugzilla.redhat.com/2571449                          
                         │     │                  https://bugzilla.redhat.com/2571450                          
                         │     │                  https://bugzilla.redhat.com/2571451                          
                         │     │                  https://bugzilla.redhat.com/2571452                          
                         │     │                  https://bugzilla.redhat.com/2571453                          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571442          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571443          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571444          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571445          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571446          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571447          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571448          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571449          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571450          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571451          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571452          
                         │     │                  https://bugzilla.redhat.com/show_bug.cgi?id=2571453          
                         │     │                  https://creativecommons.org/licenses/by/4.0/                 
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97033
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97034
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97035
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97036
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97037
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97038
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97039
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97040
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97041
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97042
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97043
                         │     │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97054
                         │     │                  https://errata.almalinux.org/10/ALSA-2026-102587.html        
                         │     │                  https://errata.rockylinux.org/RLSA-2026:102587               
                         │     │                  https://go.dev/cl/862185                                     
                         │     │                  https://go.dev/issue/82563                                   
                         │     │                  https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM    
                         │     │                  https://linux.oracle.com/cve/CVE-2026-97054.html             
                         │     │                  https://linux.oracle.com/errata/ELSA-2026-102592.html        
                         │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97054              
                         │     │                  https://pkg.go.dev/vuln/GO-2026-6859                         
                         │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97054              
                         │     ├ PublishedDate   : 2026-11-11T05:19:58.943Z 
                         │     ╰ LastModifiedDate: 2026-11-16T16:17:56.29Z 
                         ├ [3] ╭ VulnerabilityID : CVE-2026-97044 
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97044 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:d9326c9a8f10cfd7994bccc3fa3a4c82a1da5c1ce363cbf2fe98c
                         │     │                   cb5e52ce57a 
                         │     ├ Title           : [x/net/idna, net/http: excessive CPU consumption in IDNA
                         │     │                   processing] 
                         │     ├ Description     : Conversion of Unicode hostnames to ASCII did not limit the
                         │     │                   maximum size of DNS labels, resulting in potential excessive
                         │     │                    CPU consumption while processing a long, invalid hostname.
                         │     │                   IDNA processing now checks the length of labels for validity
                         │     │                    before conversion. 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://advisory.echohq.com/cve/CVE-2026-97044           
                         │                        https://go.dev/cl/851666                                 
                         │                        https://go.dev/cl/851765                                 
                         │                        https://go.dev/cl/868821                                 
                         │                        https://go.dev/cl/868822                                 
                         │                        https://go.dev/issue/82374                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7051                     
                         ├ [4] ╭ VulnerabilityID : CVE-2026-97047 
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97047 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:5325b7092d8ea3f55b108826cd4d94c3f9edb45e8e1e24fea7407
                         │     │                   8bf3701eadf 
                         │     ├ Title           : [http2: avoid O(N^2) in trailer deduplication] 
                         │     ├ Description     : A malicious backend returning a very large number of
                         │     │                   trailers could cause excessive consumption in ReverseProxy,
                         │     │                   due to inefficient trailer deduplication in the net/http
                         │     │                   server. The server now handles deduplication of large
                         │     │                   numbers of trailers more efficiently. 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://advisory.echohq.com/cve/CVE-2026-97047           
                         │                        https://go.dev/cl/862201                                 
                         │                        https://go.dev/cl/868107                                 
                         │                        https://go.dev/cl/868481                                 
                         │                        https://go.dev/cl/868821                                 
                         │                        https://go.dev/issue/82948                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7052                     
                         ├ [5] ╭ VulnerabilityID : CVE-2026-97048 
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97048 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:25206933445ee1aeddfd971d842287556054156c12f08abb5cd32
                         │     │                   7590367a44d 
                         │     ├ Title           : [all: avoid excessive allocations in MIME media type decoding] 
                         │     ├ Description     : A maliciously-crafted Content-Type or Content-Disposition
                         │     │                   header could cause excessive allocations in parsing, by
                         │     │                   including large numbers of unused RFC 2231 continuation
                         │     │                   parameters. This affects net/http.Request form parsing,
                         │     │                   net/http/httputil.ReverseProxy, and mime/multipart.Reader.[
                         │     │                   m 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://go.dev/cl/870223                                 
                         │                        https://go.dev/issue/83243                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7037                     
                         ├ [6] ╭ VulnerabilityID : CVE-2026-97049 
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97049 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:5c3a380ce68d8f1ab95e6816c7e33e49e0f0b3b1559061531eecd
                         │     │                   6b63a2f4a1c 
                         │     ├ Title           : [mime/multipart: don't pin a large content-disposition header] 
                         │     ├ Description     : A Content-Disposition header containing a small field and/or
                         │     │                    file name in a long header value (filled with spaces or
                         │     │                   other parameters) pinned the entire header in memory while
                         │     │                   only counting the field and file name against parsing
                         │     │                   limits. 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://go.dev/cl/870224                                 
                         │                        https://go.dev/issue/83244                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7039                     
                         ├ [7] ╭ VulnerabilityID : CVE-2026-97050 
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
                         │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                         │     │                  │         737467bc7e09a56dd958 
                         │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                         │     │                            8dec681445f968223609 
                         │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97050 
                         │     ├ DataSource       ╭ ID  : govulndb 
                         │     │                  ├ Name: The Go Vulnerability Database 
                         │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
                         │     ├ Fingerprint     : sha256:0266ddfc3a617bc7d57c6aa9af50d502727d2c99c27007a6f244e
                         │     │                   4fec4684554 
                         │     ├ Title           : Excessive memory consumption from unused JSON errors in
                         │     │                   decoding in encoding/json 
                         │     ├ Description     : When using the ReportErrorsWithLegacySemantics(true) option
                         │     │                   (always set by encoding/json, off by default in
                         │     │                   encoding/json/v2), a malicious input could cause decoding to
                         │     │                    construct a large number of error values, leading to CPU
                         │     │                   and/or memory consumption disproportionate to the input
                         │     │                   size. 
                         │     ├ Severity        : UNKNOWN 
                         │     ╰ References                                                                
                         │                        ─────────────────────────────────────────────────────────
                         │                        https://go.dev/cl/870225                                 
                         │                        https://go.dev/cl/871243                                 
                         │                        https://go.dev/issue/83251                               
                         │                        https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                         │                        https://pkg.go.dev/vuln/GO-2026-7038                     
                         ╰ [8] ╭ VulnerabilityID : CVE-2026-97053 
                               ├ VendorIDs                    
                               │                  ────────────
                               │                  GO-2026-7049
                               ├ PkgID           : stdlib@v1.27.3 
                               ├ PkgName         : stdlib 
                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
                               │                  ╰ UID : 7182452de0c4fa6 
                               ├ InstalledVersion: v1.27.3 
                               ├ FixedVersion    : 1.26.12, 1.27.5 
                               ├ Status          : fixed 
                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                               │                  │         737467bc7e09a56dd958 
                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                               │                            8dec681445f968223609 
                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97053 
                               ├ DataSource       ╭ ID  : govulndb 
                               │                  ├ Name: The Go Vulnerability Database 
                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
                               ├ Fingerprint     : sha256:343aa8c86f973602dbd7b634dc4f677c6af668cee744f149a9ad3
                               │                   38080677612 
                               ├ Title           : [net/http: avoid using HTTP/2 for proxy connections] 
                               ├ Description     : Under certain circumstances, an HTTPS proxy could observe
                               │                   the content of HTTPS requests sent by a net/http client. If
                               │                   the client is configured to use an https:// proxy, and the
                               │                   client sends an unencrypted HTTP request to some target host
                               │                    via the proxy, the encrypted connection to the proxy was
                               │                   improperly placed in the client connection pool under the
                               │                   address of the target host. A subsequent encrypted HTTPS
                               │                   request to that target would then be sent directly to the
                               │                   proxy. 
                               ├ Severity        : UNKNOWN 
                               ╰ References                                                                
                                                  ─────────────────────────────────────────────────────────
                                                  https://go.dev/cl/865664                                 
                                                  https://go.dev/cl/865947                                 
                                                  https://go.dev/cl/867325                                 
                                                  https://go.dev/issue/83349                               
                                                  https://groups.google.com/g/golang-announce/c/m-SiZ8ZdQyI
                                                  https://pkg.go.dev/vuln/GO-2026-7049                     
```
