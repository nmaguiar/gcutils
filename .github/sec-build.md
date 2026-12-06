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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │     │                  ╰ UID : f2194b741b0a1729 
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
│                        │     ├ Fingerprint     : sha256:e21d178680cb86c1c30007d89a1f8f99a8c8b105225a25176e006
│                        │     │                   cb311b0fbfa 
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
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : b2f352ccdd945f30 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6ee169c34574afbca060780aa1e26afa264c34207ec8170b554bc
│                        │     │                   b0bd878361e 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : b2f352ccdd945f30 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:96bb169c483ff725a664422a02553d78fb876c03d7d4f151b8dac
│                        │     │                   25861cfbcc3 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [3] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 7fc18fed89e8a080 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:2d1e61d263fdc5a732f4dd88312cb4ac66c7a9bf9d9c064fde402
│                              │                   85a893d61cc 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
├ [5]  ╭ Target         : usr/bin/promtool 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │     │                  ╰ UID : 432a375e36dd19bd 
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
│                        │     ├ Fingerprint     : sha256:e8a0339fd8eafca39095ec176fc626276b86a4ba2596c70bc3b2b
│                        │     │                   6aca07792ed 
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
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 7bf64e331062b40 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1eb1eb7a1be484e93f6ebc51770b2bbc37d6200cf0dcedc6252a4
│                        │     │                   e1461f7010a 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 7bf64e331062b40 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:3eadd317a8d4b6b12656a03f5472e5d539880035920800db21258
│                        │     │                   0ab12d5ca0c 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [3] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 7c38b8addeabcb18 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:73f476156752e0c215055eb0142117316b7a55d0ad0acd6c71a16
│                              │                   3a1a9c324b2 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│                        ╰ [1] ╭ VulnerabilityID : GO-2026-5932 
│                              ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                              ├ PkgName         : golang.org/x/crypto 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                              │                  ╰ UID : 1b756d46ddc0b5bc 
│                              ├ InstalledVersion: v0.58.0 
│                              ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:972a949b12b4308e22ce75ad89549ffff90fb074122b1b5821770
│                              │                   74feb5daf2d 
│                              ├ Title           : The golang.org/x/crypto/openpgp package is unmaintained,
│                              │                   unsafe by design, and has known security issues 
│                              ├ Description     : The golang.org/x/crypto/openpgp package is unsafe by design,
│                              │                    has numerous known security issues, is not maintained, and
│                              │                   should not be used.
│                              │                   
│                              │                   If you are required to interoperate with OpenPGP systems and
│                              │                    need a maintained package, consider
│                              │                   github.com/ProtonMail/go-crypto/openpgp which is a
│                              │                   maintained fork that aims to be a drop-in replacement for
│                              │                   this package. 
│                              ├ Severity        : UNKNOWN 
│                              ╰ References                                           
│                                                 ────────────────────────────────────
│                                                 https://go.dev/issue/44226          
│                                                 https://go.dev/issue/81227          
│                                                 https://pkg.go.dev/vuln/GO-2026-5932
├ [7]  ╭ Target         : usr/share/grafana/data/plugins-bundled/cloudwatch/gpx_grafana_cloudwatch_datasource_l
│      │                  inux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ─ [0] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:3a7af93539bb1a0aa627c5812e28611960ea6ae9393af65a1b047
│                              │                   5295550067d 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
├ [8]  ╭ Target         : usr/share/grafana/data/plugins-bundled/elasticsearch/gpx_grafana_elasticsearch_dataso
│      │                  urce_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ─ [0] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:646627ff7ddfa784130eb8e110311e422e1987210696900117d51
│                              │                   4de76e794aa 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
├ [9]  ╭ Target         : usr/share/grafana/data/plugins-bundled/grafana-postgresql-datasource/gpx_grafana_post
│      │                  gresql_datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 12ffa375839e7098 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a0ff61430fed534ef92c3e83f8e04f4dc7d78a74b21e4caba99b7
│                        │     │                   0949d0553b1 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 12ffa375839e7098 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:a697b1b0c64b47acd68c05f717d633dfdd4740cb29e5bd0bf75ab
│                        │     │                   8bc76006330 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [2] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:a62f7ab40effe0b3abfbfdc138b47d6fea984c4cc49637044b021
│                              │                   11263fa4ebe 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://bugzilla.redhat.com/2571447                          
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 24feaac1a7f10ab5 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:20a3f81af8f527b5edea941885bc9bebfb947734441202aaf15ea
│                        │     │                   fb1273ec042 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 24feaac1a7f10ab5 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7de0e296c7ad62d2db93872c2a0ad6a98efee5c0e1d59f84fd20f
│                        │     │                   348691f1118 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [2] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:7ae990b4c279ee4491576b4f7953b7a8a44a653c80f155a4604e3
│                              │                   0dab2b00b76 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-128085 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-q7gw-24fr-5p69
│                        │     ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │     ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │     │                  ╰ UID : 19fa76dbda72d56d 
│                        │     ├ InstalledVersion: v1.45.0 
│                        │     ├ FixedVersion    : 1.47.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:458b9712fc79327efc2e36fbef048e4e384b0b89fe43ac6139555
│                        │     │                   09177d10221 
│                        │     ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │     │                   go.opentelemetry.io/otel/sdk/log:
│                        │     │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │     │                   Service via attribute truncation bypass using Unicode
│                        │     │                   replacement characters 
│                        │     ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │     │                   From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │     │                   version 1.35.0 until version 1.47.0, the
│                        │     │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │     │                   truncation paths in sdk/internal/attrnorm,
│                        │     │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │     │                   valid U+FFFD replacement characters. This is a distinct
│                        │     │                   incomplete-fix defect in the replacement truncation code
│                        │     │                   introduced by the remediation for CVE-2026-81869. Values
│                        │     │                   composed of or dominated by those characters can therefore
│                        │     │                   exceed the configured character and memory bound in span,
│                        │     │                   log-record, and auto-instrumentation trace attributes.
│                        │     │                   Attacker-controlled telemetry attributes can increase
│                        │     │                   retained memory and pipeline pressure, while confidentiality
│                        │     │                    and integrity are not affected. This issue is fixed in
│                        │     │                   version 1.47.0. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-135
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ ghsa  : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                  │        │           /A:L 
│                        │     │                  │        ╰ V3Score : 5.3 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:L 
│                        │     │                           ╰ V3Score : 5.3 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-128085       
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-128085              
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/commit/017
│                        │     │                  b08c7f1018b619991aaf6b2299d4beb9da1d3                        
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/log/v1.47.0                                           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/v1.47.0                                               
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/trace/v1.47.0                                             
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/security/a
│                        │     │                  dvisories/GHSA-q7gw-24fr-5p69                                
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085             
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-128085             
│                        │     ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │     ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-128085 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-q7gw-24fr-5p69
│                        │     ├ PkgID           : go.opentelemetry.io/otel/trace@v1.45.0 
│                        │     ├ PkgName         : go.opentelemetry.io/otel/trace 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/trace@v1.45.0 
│                        │     │                  ╰ UID : 46e1f3578d0ac3d5 
│                        │     ├ InstalledVersion: v1.45.0 
│                        │     ├ FixedVersion    : 1.47.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:3e4090921ade444058fbaa65be2e4489071397dacb57ee03c04ab
│                        │     │                   70038f1f886 
│                        │     ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │     │                   go.opentelemetry.io/otel/sdk/log:
│                        │     │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │     │                   Service via attribute truncation bypass using Unicode
│                        │     │                   replacement characters 
│                        │     ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │     │                   From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │     │                   version 1.35.0 until version 1.47.0, the
│                        │     │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │     │                   truncation paths in sdk/internal/attrnorm,
│                        │     │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │     │                   valid U+FFFD replacement characters. This is a distinct
│                        │     │                   incomplete-fix defect in the replacement truncation code
│                        │     │                   introduced by the remediation for CVE-2026-81869. Values
│                        │     │                   composed of or dominated by those characters can therefore
│                        │     │                   exceed the configured character and memory bound in span,
│                        │     │                   log-record, and auto-instrumentation trace attributes.
│                        │     │                   Attacker-controlled telemetry attributes can increase
│                        │     │                   retained memory and pipeline pressure, while confidentiality
│                        │     │                    and integrity are not affected. This issue is fixed in
│                        │     │                   version 1.47.0. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-135
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ ghsa  : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                  │        │           /A:L 
│                        │     │                  │        ╰ V3Score : 5.3 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:L 
│                        │     │                           ╰ V3Score : 5.3 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-128085       
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-128085              
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/commit/017
│                        │     │                  b08c7f1018b619991aaf6b2299d4beb9da1d3                        
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/log/v1.47.0                                           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/v1.47.0                                               
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/trace/v1.47.0                                             
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/security/a
│                        │     │                  dvisories/GHSA-q7gw-24fr-5p69                                
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085             
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-128085             
│                        │     ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │     ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
│                        ╰ [2] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : f9d23ae3a2c57249 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:016bbb93352232e0ca180870216e244205662af60ac21908dee36
│                              │                   958c7059955 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
├ [12] ╭ Target         : usr/share/grafana/data/plugins-bundled/jaeger/gpx_grafana-jaeger-datasource_linux_amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : b5cf763486e6b0b6 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e5c7d2175cb4fde0403567b2584168deb8acc074eb06b1bb20ee2
│                        │     │                   616a1737265 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : b5cf763486e6b0b6 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:034c65f5296d0782134683b935397ec0dacffe2e26a3490144c50
│                        │     │                   8b7064d8ec7 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [2] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:510e409638431b5f73d700a76ad732ab667ef6c6e1c9e28335649
│                              │                   8da03868d98 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-128085 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-q7gw-24fr-5p69
│                        │     ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.46.0 
│                        │     ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.46.0 
│                        │     │                  ╰ UID : 10ba5a59e548f6df 
│                        │     ├ InstalledVersion: v1.46.0 
│                        │     ├ FixedVersion    : 1.47.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:7a555048e6ad375846e5ebaa19ed67c2353d3ae46ba63017d6152
│                        │     │                   2e57ae45aea 
│                        │     ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │     │                   go.opentelemetry.io/otel/sdk/log:
│                        │     │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │     │                   Service via attribute truncation bypass using Unicode
│                        │     │                   replacement characters 
│                        │     ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │     │                   From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │     │                   version 1.35.0 until version 1.47.0, the
│                        │     │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │     │                   truncation paths in sdk/internal/attrnorm,
│                        │     │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │     │                   valid U+FFFD replacement characters. This is a distinct
│                        │     │                   incomplete-fix defect in the replacement truncation code
│                        │     │                   introduced by the remediation for CVE-2026-81869. Values
│                        │     │                   composed of or dominated by those characters can therefore
│                        │     │                   exceed the configured character and memory bound in span,
│                        │     │                   log-record, and auto-instrumentation trace attributes.
│                        │     │                   Attacker-controlled telemetry attributes can increase
│                        │     │                   retained memory and pipeline pressure, while confidentiality
│                        │     │                    and integrity are not affected. This issue is fixed in
│                        │     │                   version 1.47.0. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-135
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ ghsa  : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                  │        │           /A:L 
│                        │     │                  │        ╰ V3Score : 5.3 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:L 
│                        │     │                           ╰ V3Score : 5.3 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-128085       
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-128085              
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/commit/017
│                        │     │                  b08c7f1018b619991aaf6b2299d4beb9da1d3                        
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/log/v1.47.0                                           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/v1.47.0                                               
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/trace/v1.47.0                                             
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/security/a
│                        │     │                  dvisories/GHSA-q7gw-24fr-5p69                                
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085             
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-128085             
│                        │     ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │     ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-128085 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-q7gw-24fr-5p69
│                        │     ├ PkgID           : go.opentelemetry.io/otel/sdk/log@v0.22.0 
│                        │     ├ PkgName         : go.opentelemetry.io/otel/sdk/log 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk/log@v0.22.0 
│                        │     │                  ╰ UID : 19523d1006fa621 
│                        │     ├ InstalledVersion: v0.22.0 
│                        │     ├ FixedVersion    : 1.47.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:639e61c5e7b23b8200092f0ee8e3da634e38a6f518cb732c136b9
│                        │     │                   03ba59e984b 
│                        │     ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │     │                   go.opentelemetry.io/otel/sdk/log:
│                        │     │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │     │                   Service via attribute truncation bypass using Unicode
│                        │     │                   replacement characters 
│                        │     ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │     │                   From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │     │                   version 1.35.0 until version 1.47.0, the
│                        │     │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │     │                   truncation paths in sdk/internal/attrnorm,
│                        │     │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │     │                   valid U+FFFD replacement characters. This is a distinct
│                        │     │                   incomplete-fix defect in the replacement truncation code
│                        │     │                   introduced by the remediation for CVE-2026-81869. Values
│                        │     │                   composed of or dominated by those characters can therefore
│                        │     │                   exceed the configured character and memory bound in span,
│                        │     │                   log-record, and auto-instrumentation trace attributes.
│                        │     │                   Attacker-controlled telemetry attributes can increase
│                        │     │                   retained memory and pipeline pressure, while confidentiality
│                        │     │                    and integrity are not affected. This issue is fixed in
│                        │     │                   version 1.47.0. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-135
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ ghsa  : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                  │        │           /A:L 
│                        │     │                  │        ╰ V3Score : 5.3 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:L 
│                        │     │                           ╰ V3Score : 5.3 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-128085       
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-128085              
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/commit/017
│                        │     │                  b08c7f1018b619991aaf6b2299d4beb9da1d3                        
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/log/v1.47.0                                           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/v1.47.0                                               
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/trace/v1.47.0                                             
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/security/a
│                        │     │                  dvisories/GHSA-q7gw-24fr-5p69                                
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085             
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-128085             
│                        │     ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │     ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-128085 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-q7gw-24fr-5p69
│                        │     ├ PkgID           : go.opentelemetry.io/otel/trace@v1.46.0 
│                        │     ├ PkgName         : go.opentelemetry.io/otel/trace 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/trace@v1.46.0 
│                        │     │                  ╰ UID : a1919cb9320ac388 
│                        │     ├ InstalledVersion: v1.46.0 
│                        │     ├ FixedVersion    : 1.47.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:b65aa3db570302d230bfc12a242b1967b780db0254546b48f6265
│                        │     │                   59e32bc9d59 
│                        │     ├ Title           : go.opentelemetry.io/otel/sdk:
│                        │     │                   go.opentelemetry.io/otel/sdk/log:
│                        │     │                   go.opentelemetry.io/otel/trace: OpenTelemetry-Go: Denial of
│                        │     │                   Service via attribute truncation bypass using Unicode
│                        │     │                   replacement characters 
│                        │     ├ Description     : OpenTelemetry-Go is the Go implementation of OpenTelemetry.
│                        │     │                   From SDK version 1.33.0, SDK log version 0.9.0, and trace
│                        │     │                   version 1.35.0 until version 1.47.0, the
│                        │     │                   AttributeValueLengthLimit and WithAttributeValueLengthLimit
│                        │     │                   truncation paths in sdk/internal/attrnorm,
│                        │     │                   sdk/log/internal/attrnorm, and trace/auto.go do not count
│                        │     │                   valid U+FFFD replacement characters. This is a distinct
│                        │     │                   incomplete-fix defect in the replacement truncation code
│                        │     │                   introduced by the remediation for CVE-2026-81869. Values
│                        │     │                   composed of or dominated by those characters can therefore
│                        │     │                   exceed the configured character and memory bound in span,
│                        │     │                   log-record, and auto-instrumentation trace attributes.
│                        │     │                   Attacker-controlled telemetry attributes can increase
│                        │     │                   retained memory and pipeline pressure, while confidentiality
│                        │     │                    and integrity are not affected. This issue is fixed in
│                        │     │                   version 1.47.0. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-135
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ ghsa  : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                  │        │           /A:L 
│                        │     │                  │        ╰ V3Score : 5.3 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:L 
│                        │     │                           ╰ V3Score : 5.3 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-128085       
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-128085              
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/commit/017
│                        │     │                  b08c7f1018b619991aaf6b2299d4beb9da1d3                        
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/log/v1.47.0                                           
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/sdk/v1.47.0                                               
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/releases/t
│                        │     │                  ag/trace/v1.47.0                                             
│                        │     │                  https://github.com/open-telemetry/opentelemetry-go/security/a
│                        │     │                  dvisories/GHSA-q7gw-24fr-5p69                                
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-128085             
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-128085             
│                        │     ├ PublishedDate   : 2026-11-13T19:19:31.193Z 
│                        │     ╰ LastModifiedDate: 2026-11-18T05:19:02.727Z 
│                        ├ [3] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.57.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.57.0 
│                        │     │                  ╰ UID : 8222d7366255a98c 
│                        │     ├ InstalledVersion: v0.57.0 
│                        │     ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e8b32db6a3fc40177f49aa071ed285e35d5677ceb544cd8e68168
│                        │     │                   067fcf02826 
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
│                        ├ [4] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.60.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.60.0 
│                        │     │                  ╰ UID : a0b6bde3813753f1 
│                        │     ├ InstalledVersion: v0.60.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6d791bba0f1e3af9317e23edf90ed001e0bcd07ee22187021fff8
│                        │     │                   35d97660008 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [5] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.60.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.60.0 
│                        │     │                  ╰ UID : a0b6bde3813753f1 
│                        │     ├ InstalledVersion: v0.60.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:103c299e4e822ff50cc98dba2882c52a4d363e38bf547a3c1ee00
│                        │     │                   218148dfc81 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [6] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:262fd2117399eb289470685ef35e50ce0a17fe7435e3cb0c3d45b
│                              │                   cc5065b6f87 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : GO-2026-5932 
│                        │     ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                        │     ├ PkgName         : golang.org/x/crypto 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                        │     │                  ╰ UID : 32ce2df3321000e9 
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
│                        │     ├ Fingerprint     : sha256:9683a738d0c90e77060db2dbc7fc867d2e4cc07575240a7e2c53d
│                        │     │                   de65e71efe2 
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
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 110395b92a7212c4 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5379758a295370ef3520db9c8cc84aeabc25bb8109c9f9f0a7399
│                        │     │                   0d557c37143 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 110395b92a7212c4 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:86a661499829562d25c67d1c1fc43b85e2cbd8527cd2d0bf6ca65
│                        │     │                   227a4307437 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [3] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:efe82b024ce6cde877fecf69f85a8896ddddb9a950abf11498b48
│                              │                   20abf7f6df0 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│                        │      ├ VendorSeverity   ╭ ghsa  : 2 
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
│                        │      ├ VendorSeverity   ╭ ghsa  : 2 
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
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:93617              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98479              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78669         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78669                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548341                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515820           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515827           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515838           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56853 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56858 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56860 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-93617.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98479                 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :H/A:N 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :H/A:N 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:90424              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78660         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78660                
│                        │      │                  https://bugzilla.redhat.com/2528050                           
│                        │      │                  https://bugzilla.redhat.com/2548334                           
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-90424.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        │      │                  ├ amazon : 2 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [9]  ╭ VulnerabilityID : CVE-2026-111943 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98539              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-111943        
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-98539.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98539                 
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
│                        ├ [10] ╭ VulnerabilityID : CVE-2026-78667 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98502              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-98502.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98502                 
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
│                        ├ [11] ╭ VulnerabilityID : CVE-2026-78669 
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
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:93617              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98479              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78669         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78669                
│                        │      │                  https://bugzilla.redhat.com/2548334                           
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548341                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515815           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515820           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515827           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515838           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2515839           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548336           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2548344           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-33818 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56853 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56858 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56860 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-56862 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-78669 
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-97031 
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-93617.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98479                 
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
│                        ├ [12] ╭ VulnerabilityID : CVE-2026-97031 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98502              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-98502.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98502                 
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
│                        ├ [13] ╭ VulnerabilityID : CVE-2026-56866 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [14] ╭ VulnerabilityID : CVE-2026-78659 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [15] ╭ VulnerabilityID : CVE-2026-78660 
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
│                        │      │                  ├ rocky      : 3 
│                        │      │                  ╰ ubuntu     : 2 
│                        │      ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                  │         │           :H/A:N 
│                        │      │                  │         ╰ V3Score : 7.5 
│                        │      │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I
│                        │      │                            │           :H/A:N 
│                        │      │                            ╰ V3Score : 7.5 
│                        │      ├ References                                                                     
│                        │      │                  ──────────────────────────────────────────────────────────────
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:90424              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78660         
│                        │      │                  https://advisory.echohq.com/cve/CVE-2026-78660                
│                        │      │                  https://bugzilla.redhat.com/2528050                           
│                        │      │                  https://bugzilla.redhat.com/2548334                           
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-90424.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [16] ╭ VulnerabilityID : CVE-2026-78663 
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
│                        │      │                  ├ amazon : 2 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [17] ╭ VulnerabilityID : CVE-2026-94439 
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
│                        │      │                  ├ amazon : 2 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [18] ╭ VulnerabilityID : CVE-2026-94440 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98502              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-98502.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:98502                 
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
│                        ├ [19] ╭ VulnerabilityID : CVE-2026-94448 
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
│                        │      │                  ├ amazon : 2 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
│                        │      │                  https://go.dev/cl/839866                                      
│                        │      │                  https://go.dev/issue/81821                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-94448               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6599                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-94448               
│                        │      ├ PublishedDate   : 2026-10-08T23:17:05.3Z 
│                        │      ╰ LastModifiedDate: 2026-10-15T16:18:24.327Z 
│                        ├ [20] ╭ VulnerabilityID : CVE-2026-97030 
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
│                        │      │                  ├ amazon : 2 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
│                        │      │                  https://go.dev/cl/840925                                      
│                        │      │                  https://go.dev/issue/81823                                    
│                        │      │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI     
│                        │      │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97030               
│                        │      │                  https://pkg.go.dev/vuln/GO-2026-6600                          
│                        │      │                  https://www.cve.org/CVERecord?id=CVE-2026-97030               
│                        │      ├ PublishedDate   : 2026-10-08T23:17:05.91Z 
│                        │      ╰ LastModifiedDate: 2026-10-15T16:18:24.817Z 
│                        ├ [21] ╭ VulnerabilityID : CVE-2026-97032 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86196              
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-86196.html           
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:86196                 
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
│                        ├ [22] ╭ VulnerabilityID : CVE-2026-97054 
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
│                        │      │                  ├ amazon     : 2 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102586            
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
│                        │      │                  https://errata.almalinux.org/9/ALSA-2026-102586.html         
│                        │      │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│                        ╰ [23] ╭ VulnerabilityID : CVE-2026-56857 
│                               ├ VendorIDs                    
│                               │                  ────────────
│                               │                  GO-2026-6604
│                               ├ PkgID           : stdlib@v1.26.7 
│                               ├ PkgName         : stdlib 
│                               ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.26.7 
│                               │                  ╰ UID : e8c72f6b323f774f 
│                               ├ InstalledVersion: v1.26.7 
│                               ├ FixedVersion    : 1.26.9, 1.27.2 
│                               ├ Status          : fixed 
│                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e
│                               │                  │         4737467bc7e09a56dd958 
│                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd
│                               │                            38dec681445f968223609 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-56857 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:8a5c1e6dd1857c8f9b456a8aa4ec41185bdbb88957fdd128872f
│                               │                   9ed3d50fbd69 
│                               ├ Title           : os: golang: golang: Directory traversal via Windows
│                               │                   junction handling 
│                               ├ Description     : On Windows, when the target of Root.Mkdir or Root.MkdirAll
│                               │                   is a junction pointing to an empty location, the operation
│                               │                   can create a directory at the junction target even when
│                               │                   that target is located outside the root. This only applies
│                               │                   to operations where the last path component is a junction
│                               │                   (path/to/junction, but not path/junction/target). 
│                               ├ Severity        : LOW 
│                               ├ CweIDs                   
│                               │                  ────────
│                               │                  CWE-1386
│                               ├ VendorSeverity   ╭ bitnami: 4 
│                               │                  ├ photon : 4 
│                               │                  ├ redhat : 1 
│                               │                  ╰ ubuntu : 2 
│                               ├ CVSS             ╭ bitnami ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I
│                               │                  │         │           :H/A:H 
│                               │                  │         ╰ V3Score : 9.8 
│                               │                  ╰ redhat  ╭ V3Vector: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I
│                               │                            │           :L/A:N 
│                               │                            ╰ V3Score : 3.3 
│                               ├ References                                                                
│                               │                  ─────────────────────────────────────────────────────────
│                               │                  https://access.redhat.com/security/cve/CVE-2026-56857    
│                               │                  https://github.com/golang/go/issues/81739                
│                               │                  https://go.dev/cl/847305                                 
│                               │                  https://go.dev/issue/81739                               
│                               │                  https://groups.google.com/g/golang-announce/c/U2fTuyDJznI
│                               │                  https://nvd.nist.gov/vuln/detail/CVE-2026-56857          
│                               │                  https://pkg.go.dev/vuln/GO-2026-6604                     
│                               │                  https://www.cve.org/CVERecord?id=CVE-2026-56857          
│                               │                  https://www.openwall.com/lists/oss-security/2026/10/08/9 
│                               ├ PublishedDate   : 2026-10-08T23:17:01.487Z 
│                               ╰ LastModifiedDate: 2026-10-09T16:35:35.9Z 
├ [16] ╭ Target         : usr/share/grafana/data/plugins-bundled/opentsdb/gpx_grafana-opentsdb-datasource_linux
│      │                  _amd64 
│      ├ Class          : lang-pkgs 
│      ├ Type           : gobinary 
│      ├ Packages        
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 3500839ab6fc2b9f 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:bfd0622f25e6dac1543214dedf07d76561934d1ad9070ff9b3520
│                        │     │                   13ad38d9b1a 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : 3500839ab6fc2b9f 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:1f6df07a30d684125119c9a491bfb1317f76b0b4ffd3eb01bc34d
│                        │     │                   b756386143f 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [2] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:8bc8368cfc18eb6526743bd992d0278644fe13b33ed5eed9852cb
│                              │                   eb5b29c7b9c 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│      ╰ Vulnerabilities ─ [0] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:e996ad8889853b0554473e2a5cce2e3dac2927fc6c9282afa47c1
│                              │                   0925e5f8604 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│                        ╰ [1] ╭ VulnerabilityID : CVE-2026-97054 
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
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:efab09efcdf8a466d5f126cf26d4385e70eb20271dbe51c6daed0
│                              │                   77bf0d6b988 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
│      ╰ Vulnerabilities ╭ [0] ╭ VulnerabilityID : CVE-2026-21728 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-p4r4-xvrq-gvmc
│                        │     ├ PkgID           : github.com/grafana/tempo@v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │     ├ PkgName         : github.com/grafana/tempo 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/github.com/grafana/tempo@v1.5.1-0.20260910
│                        │     │                  │       130453-bcfe9f230c1d 
│                        │     │                  ╰ UID : b493fc88895e335a 
│                        │     ├ InstalledVersion: v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │     ├ FixedVersion    : 2.8.4, 2.9.2, 2.10.2 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-21728 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:2764533b73507e0bd3de566394fc90e3c57b9b5ae7a471c7279bf
│                        │     │                   289ba5b7333 
│                        │     ├ Title           : grafana/tempo: Tempo: Denial of Service via large queries 
│                        │     ├ Description     : Tempo queries with large limits can cause large memory
│                        │     │                   allocations which can impact the availability of the
│                        │     │                   service, depending on its deployment strategy.
│                        │     │                   
│                        │     │                   Mitigation can be done by setting max_result_limit in the
│                        │     │                   search config, e.g. to 262144 (2^18). Alternatively,
│                        │     │                   automatically restart the service. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-400
│                        │     │                  CWE-770
│                        │     ├ VendorSeverity   ╭ ghsa  : 3 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                  │        │           /A:H 
│                        │     │                  │        ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References       ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     │                  ...
│                        │     ├ PublishedDate   : 2026-04-24T09:16:03.71Z 
│                        │     ╰ LastModifiedDate: 2026-10-26T21:10:00.17Z 
│                        ├ [1] ╭ VulnerabilityID : CVE-2026-28377 
│                        │     ├ VendorIDs                           
│                        │     │                  ───────────────────
│                        │     │                  GHSA-ffqx-q65f-36jf
│                        │     ├ PkgID           : github.com/grafana/tempo@v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │     ├ PkgName         : github.com/grafana/tempo 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/github.com/grafana/tempo@v1.5.1-0.20260910
│                        │     │                  │       130453-bcfe9f230c1d 
│                        │     │                  ╰ UID : b493fc88895e335a 
│                        │     ├ InstalledVersion: v1.5.1-0.20260910130453-bcfe9f230c1d 
│                        │     ├ FixedVersion    : 2.10.3 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-28377 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:480d59afb2e0c196c3a8267efda30747cecd9ecad107912bad2a2
│                        │     │                   9d502531054 
│                        │     ├ Title           : Grafana Tempo: Grafana Tempo: Information disclosure of S3
│                        │     │                   encryption key via status config endpoint 
│                        │     ├ Description     : A vulnerability in Grafana Tempo exposes the S3 SSE-C
│                        │     │                   encryption key in plaintext through the /status/config
│                        │     │                   endpoint, potentially allowing unauthorized users to obtain
│                        │     │                   the key used to encrypt trace data stored in S3.
│                        │     │                   
│                        │     │                   Thanks to william_goodfellow for reporting this
│                        │     │                   vulnerability. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-326
│                        │     ├ VendorSeverity   ╭ ghsa  : 3 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N
│                        │     │                  │        │           /A:N 
│                        │     │                  │        ╰ V3Score : 7.5 
│                        │     │                  ╰ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.5 
│                        │     ├ References                                                                    
│                        │     │                  ─────────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-28377        
│                        │     │                  https://github.com/advisories/GHSA-ffqx-q65f-36jf            
│                        │     │                  https://github.com/grafana/tempo                             
│                        │     │                  https://github.com/grafana/tempo/blob/4dc3e5b0d3463a0b67498b6
│                        │     │                  62b85a148698b4afd/CHANGELOG.md?plain=1#L135                  
│                        │     │                  https://github.com/grafana/tempo/commit/bb8ca663db34a0980c975
│                        │     │                  8b40d918fda3b4dbec3                                          
│                        │     │                  https://grafana.com/security/security-advisories/cve-2026-283
│                        │     │                  77                                                           
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-28377              
│                        │     │                                                                               
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-28377              
│                        │     ├ PublishedDate   : 2026-03-26T22:16:28.46Z 
│                        │     ╰ LastModifiedDate: 2026-06-17T13:20:14.76Z 
│                        ├ [2] ╭ VulnerabilityID : CVE-2026-78661 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6860
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : ab91f6d2a07bfbae 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:560c34fff8a00904282181b049581c03faccf7396bbd504f6f720
│                        │     │                   5d7c1d4e034 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Denial of
│                        │     │                   Service via crafted HTML input 
│                        │     ├ Description     : When coalescing adjacent text nodes in addText and
│                        │     │                   fosterParent, appending to an existing TextNode's Data via
│                        │     │                   string concatenation (n.Data += text) reallocated and copied
│                        │     │                    the accumulated string on every token. Inputs containing
│                        │     │                   many short text runs separated by ignored end tags (such as
│                        │     │                   "a</x>") caused O(n^2) allocations and byte copies.
│                        │     │                   Accumulate coalesced text in per-node byte slices during
│                        │     │                   parsing and materialize Data strings once at the end of
│                        │     │                   parse. 
│                        │     ├ Severity        : HIGH 
│                        │     ├ CweIDs                  
│                        │     │                  ───────
│                        │     │                  CWE-407
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 3 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N
│                        │     │                           │           /A:H 
│                        │     │                           ╰ V3Score : 7.5 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-78661    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-78661           
│                        │     │                  https://go.dev/cl/849365                                 
│                        │     │                  https://go.dev/issue/82224                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-78661          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6860                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-78661          
│                        │     ├ PublishedDate   : 2026-10-27T22:18:05.93Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:37.673Z 
│                        ├ [3] ╭ VulnerabilityID : CVE-2026-97045 
│                        │     ├ VendorIDs                    
│                        │     │                  ────────────
│                        │     │                  GO-2026-6866
│                        │     ├ PkgID           : golang.org/x/net@v0.61.0 
│                        │     ├ PkgName         : golang.org/x/net 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/net@v0.61.0 
│                        │     │                  ╰ UID : ab91f6d2a07bfbae 
│                        │     ├ InstalledVersion: v0.61.0 
│                        │     ├ FixedVersion    : 0.62.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                        │     │                  │         737467bc7e09a56dd958 
│                        │     │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                        │     │                            8dec681445f968223609 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6a8c8c12ec90f299ac111e0dc2bffd45ababde1e534c368829f96
│                        │     │                   6693c9d1234 
│                        │     ├ Title           : golang.org/x/net/html: golang.org/x/net/html: Cross-Site
│                        │     │                   Scripting via improper namespace handling during HTML
│                        │     │                   rendering 
│                        │     ├ Description     : In childTextNodesAreLiteral, walking up the tree previously
│                        │     │                   stopped at the nearest foreign ancestor once an HTML
│                        │     │                   integration point was found. However, that integration point
│                        │     │                    may itself be a descendant of an element that was
│                        │     │                   foster-parented into a foreign namespace (such as <mglyph>
│                        │     │                   or <malignmark> fostered under <mtext>), causing a parser to
│                        │     │                    resolve the subtree in a different foreign namespace upon
│                        │     │                   re-parsing the rendered output. Continue walking the full
│                        │     │                   ancestor chain and verify that every transition from a
│                        │     │                   non-empty namespace occurs at an HTML integration point
│                        │     │                   before emitting literal text. 
│                        │     ├ Severity        : MEDIUM 
│                        │     ├ CweIDs                 
│                        │     │                  ──────
│                        │     │                  CWE-79
│                        │     ├ VendorSeverity   ╭ amazon: 3 
│                        │     │                  ├ azure : 2 
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ─ redhat ╭ V3Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L
│                        │     │                           │           /A:N 
│                        │     │                           ╰ V3Score : 6.1 
│                        │     ├ References                                                                
│                        │     │                  ─────────────────────────────────────────────────────────
│                        │     │                  https://access.redhat.com/security/cve/CVE-2026-97045    
│                        │     │                  https://advisory.echohq.com/cve/CVE-2026-97045           
│                        │     │                  https://go.dev/cl/855121                                 
│                        │     │                  https://go.dev/issue/82622                               
│                        │     │                  https://groups.google.com/g/golang-announce/c/sqrs2vTx_Xs
│                        │     │                  https://nvd.nist.gov/vuln/detail/CVE-2026-97045          
│                        │     │                  https://pkg.go.dev/vuln/GO-2026-6866                     
│                        │     │                  https://www.cve.org/CVERecord?id=CVE-2026-97045          
│                        │     ├ PublishedDate   : 2026-10-27T22:19:22.613Z 
│                        │     ╰ LastModifiedDate: 2026-11-04T17:17:38.33Z 
│                        ╰ [4] ╭ VulnerabilityID : CVE-2026-97054 
│                              ├ VendorIDs                    
│                              │                  ────────────
│                              │                  GO-2026-6859
│                              ├ PkgID           : stdlib@v1.27.3 
│                              ├ PkgName         : stdlib 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/stdlib@v1.27.3 
│                              │                  ╰ UID : 227ea72f486f7562 
│                              ├ InstalledVersion: v1.27.3 
│                              ├ FixedVersion    : 1.26.11, 1.27.4 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
│                              │                  │         737467bc7e09a56dd958 
│                              │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
│                              │                            8dec681445f968223609 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:c4a21a92bcb16454acd22a4111134b9defa49e4e33fcc27678ec1
│                              │                   59fc55fc442 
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
│                              │                  ├ amazon     : 2 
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
│                              │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
╰ [20] ╭ Target         : usr/share/grafana/data/plugins-bundled/zipkin/gpx_grafana-zipkin-datasource_linux_amd64 
       ├ Class          : lang-pkgs 
       ├ Type           : gobinary 
       ├ Packages        
       ╰ Vulnerabilities ─ [0] ╭ VulnerabilityID : CVE-2026-97054 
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
                               ├ Layer            ╭ Digest: sha256:2172a7f2f729c152fecea6921e04b57ca19a0b1be0e4
                               │                  │         737467bc7e09a56dd958 
                               │                  ╰ DiffID: sha256:933b2857485447e46f70b9b11e18cfc7619b283bbdd3
                               │                            8dec681445f968223609 
                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
                               ├ DataSource       ╭ ID  : govulndb 
                               │                  ├ Name: The Go Vulnerability Database 
                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
                               ├ Fingerprint     : sha256:0f187a2b3924ba07fa27a6e3b45978d5deed9e211a8af71b30c4e
                               │                   29697613dbc 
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
                               │                  ├ amazon     : 2 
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
                               │                  https://errata.rockylinux.org/RLSA-2026:102586               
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
