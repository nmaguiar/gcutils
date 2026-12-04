```yaml
╭ [0]  ╭ Target: nmaguiar/gcutils:build (alpine 3.25.0_alpha20260805) 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:6c3088683d9c84bdd82adbbcbbfc2b0077787a040d18d523cb16b
│                        │     │                   32332476dbd 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b6ae90f11ff691d1ce0bb979c7683b3bf5f55801d76e2f1c7790a
│                        │     │                   627f51174b1 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:8ea417bd13fd68eeab385e9d98721ad983a01f6fdb90bc0fd9997
│                        │     │                   2d7760a8409 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:703f9776427e478e5467c7d5122bc28dc3f0618040a1d908df94e
│                              │                   af658e19505 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:41c8610f1a18c71e10ead14207bd592a47be67f7d7ce965436070
│                        │     │                   01057164362 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:b178d67a689160fe4ea9f0583e53495a371b023dfbc5c642fec0a
│                        │     │                   c55c1d4550f 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:fe42659b523cce32d5c0b6ecdd22967853f3317fdbd6159237602
│                        │     │                   7e00705a323 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:49ecd6d173b1117dbfe734b8c1819d9cab6bf060f3f98a8f116d4
│                              │                   58908d69291 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     │                  GO-2026-6860       
│                        │     ├ PkgID           : github.com/openfga/openfga@v1.18.3 
│                        │     ├ PkgName         : github.com/openfga/openfga 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/github.com/openfga/openfga@v1.18.3 
│                        │     │                  ╰ UID : ec99f68f79f53825 
│                        │     ├ InstalledVersion: v1.18.3 
│                        │     ├ FixedVersion    : 1.23.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-137181 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:6651f5edcfde04cf175edc13d56da809459321ac07c0ffc1d7d02
│                        │     │                   b5f675fed9a 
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
│                        │     │                  ╰ redhat: 2 
│                        │     ├ CVSS             ╭ ghsa   ╭ V40Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/
│                        │     │                  │        │            VI:H/VA:N/SC:H/SI:H/SA:N 
│                        │     │                  │        ╰ V40Score : 7.1 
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
│                        │     ╰ LastModifiedDate: 2026-12-01T14:18:12.513Z 
│                        ╰ [1] ╭ VulnerabilityID : GO-2026-5932 
│                              ├ PkgID           : golang.org/x/crypto@v0.58.0 
│                              ├ PkgName         : golang.org/x/crypto 
│                              ├ PkgIdentifier    ╭ PURL: pkg:golang/golang.org/x/crypto@v0.58.0 
│                              │                  ╰ UID : 1b756d46ddc0b5bc 
│                              ├ InstalledVersion: v0.58.0 
│                              ├ FixedVersion    : 0.58.1-0.20261009181718-2f1f834330b2 
│                              ├ Status          : fixed 
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:83bc8d31409753e5b0f7d61dab6f8b071aad42136f982f1f3f875
│                              │                   26bde09db47 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:c7b2a47da4aca39f61835a89b3e8b93e956067dbf55fd878e00c3
│                              │                   5e1baf1ae3b 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:fbb358e1864c0d7e8491f816c2942457a5c94922a9c8437f7df35
│                              │                   944907c31e8 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:824b13536308e2bae1b16d2c3ed529a6eab1726a5326e06250e9c
│                        │     │                   d19b4d91da7 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:5a64264f2200a68751c64b4cc7aa5f8dff92c960cd2537d5cf1d5
│                        │     │                   ce90cbe0f92 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:d4b12afa9dc185ca0474d7c540d4132b306975dc8eddce2d1cbd2
│                              │                   416861ae02e 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:325e9ae6209ef2e2824a6f66a440dac16d588af5781d58bf259c4
│                        │     │                   3ae2e0304fe 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:7a1f375a77eec5de56efe747eb943b34a903ef935f18e2026f762
│                        │     │                   3c8c3376178 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:1c7fad932f908d20901ba0d09983427d84813a0cd11929b3d12c4
│                              │                   73eb8a7e5c7 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     │                  GO-2026-6860       
│                        │     ├ PkgID           : go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │     ├ PkgName         : go.opentelemetry.io/otel/sdk 
│                        │     ├ PkgIdentifier    ╭ PURL: pkg:golang/go.opentelemetry.io/otel/sdk@v1.45.0 
│                        │     │                  ╰ UID : 19fa76dbda72d56d 
│                        │     ├ InstalledVersion: v1.45.0 
│                        │     ├ FixedVersion    : 1.47.0 
│                        │     ├ Status          : fixed 
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:286fe4a397a3610b8687d85dcb0e1228b373bc8604b1ced6b2df8
│                        │     │                   e0310931049 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:1d9ef09a6de46729fa05cfb33255acd23633ee73b63b3b40dea3c
│                        │     │                   df1334df7a6 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:9c82218ac44491f6c1483066445f48a4d68e2e20efd920ba90a79
│                              │                   e06720eca4b 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:07c522b375d161b6ab6dda5b205667eccf34094ad644055f9b8f3
│                        │     │                   12b9cdf911c 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:af85d98dc00728d1db8bd1c790c790c08e417046ce3c276995dba
│                        │     │                   adde60fa593 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:d7f6a9be7fd417971837c7dd1286815bf120ae237afb7b2ccb2a7
│                              │                   3a4038d9651 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:b7fa3e2d6063042e69dbd3f4bd2e53ed6c4f0f8aa4509ffd904e7
│                        │     │                   57bb19214de 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:5ca33e0f12046d439c2bc4252af630208dc8770137a20fddbdeba
│                        │     │                   62ff19ea5e2 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:7b2c00d393b50971b40f9bf70a8c864b97a18854276c79b837dff
│                        │     │                   2d7b19d978d 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d830db6159b3b63a52d82acf3d26654b85862d67431e5e79bf9a1
│                        │     │                   d1a006fbb21 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:2ad6141c0f9220ac3e78e401352396c22e4fb651ce0ab2792a3ae
│                        │     │                   a193cac09f0 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:d80436d1c002a88f604289b4feb8dc271c3865306f1d0efbbaced
│                        │     │                   6c7fdefa9bd 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:d5cb54671ad99f60f52f4f01aadf2ce6f48b37ccbd31aae7dc21b
│                              │                   b05bf25a21f 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:26a21931905977b2ed6cf63c13ad1426930c59891f6d3f02553b9
│                        │     │                   597a770e00b 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:53683d9cbd5e16e5fb5705de56b2452b57a8c3798635887fdb200
│                        │     │                   716518a50ee 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:9ae8c32965891bbd2e71b1489b59637487942e65ff16189433476
│                        │     │                   9991d16dbba 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:48a2f476389d4e32d34f45965fd9c220dfbc070c8a6a9dc8dbf93
│                              │                   fb4f2688e8b 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:c14ea677544bfeafa751fc3a79b418447400bd5919f60cf185ad
│                        │      │                   c37e620f3361 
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ SeveritySource  : ghsa 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-128085 
│                        │      ├ DataSource       ╭ ID  : ghsa 
│                        │      │                  ├ Name: GitHub Security Advisory Go 
│                        │      │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+
│                        │      │                          ecosystem%3Ago 
│                        │      ├ Fingerprint     : sha256:f93c0707de4f0278cfdff128a317edc316b58f432e44414bc192
│                        │      │                   2055113477c3 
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:7b5798feda21a8604f4ecc0e7d195499a81f9cb976dbc0f958a0
│                        │      │                   782a144ec49d 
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78669 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:73b784b0c8d2ebfa23188c7cdb84ef78de9ec83ecd108c2af51c
│                        │      │                   4b7ab6c0d618 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:88189              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98479              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78669         
│                        │      │                  https://bugzilla.redhat.com/2548336                           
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-88189.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78659 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:4d411ad323e93445ca681596ebb20867670b4fcac2a7f9f5d435
│                        │      │                   ca6082fdf887 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78659         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78660 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:59223b88e45bf539f79cfad8233d245501496fca2d112b9a3d2c
│                        │      │                   f23b90cccca0 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78660         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78663 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:494278efbdbd97a79ba5175261338d82f245cfde6d8bede8517d
│                        │      │                   7b3d95d753ab 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78663         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97032 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:58538042b374847af7a87e34aa5ca59d0108c3b1b810fb9dbd09
│                        │      │                   dabae06bb03d 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97032         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:623cb5b83ba13b9e3dffc49d3d0d58b5903f2894ea8d1b55966f
│                        │      │                   6172821c73bb 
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-111943 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:f9e7531aac1900dad658d64c2ac6e767cf6188f206ed0fbfe896
│                        │      │                   fef53a6a1bd9 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:95638              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98539              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-111943        
│                        │      │                  https://bugzilla.redhat.com/2556068                           
│                        │      │                  https://bugzilla.redhat.com/show_bug.cgi?id=2556068           
│                        │      │                  https://creativecommons.org/licenses/by/4.0/                  
│                        │      │                  https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-111943
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-95638.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78667 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:13aac24c2b9b5ceee04fe7677f4a755f3073f94f04e4b761d37c
│                        │      │                   22166563fdf3 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:89760              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98502              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78667         
│                        │      │                  https://bugzilla.redhat.com/2548334                           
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-89760.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78669 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:1a53dcd600e305be878f3f5fc801b2cb19ccc562105c068a7548
│                        │      │                   5c6062ed85a1 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:88189              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98479              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78669         
│                        │      │                  https://bugzilla.redhat.com/2548336                           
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-88189.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97031 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:f3c0a6de27c945c7ccefa28220ca95ba12a94d9a1c079f81fab0
│                        │      │                   dead0e22de67 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:88189              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98502              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97031         
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-88189.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-56866 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:8fb534b1c7fa1ae85776b95754ffc31016b8015d7b88202216f2
│                        │      │                   8c1d3e7a50c3 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78659 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:3d16ea2e9ede2e2fc05be1dcb7b52bfb4accbb66d07d8f9b6802
│                        │      │                   07f71ec9baa5 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78659         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78660 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:958b5f5c0dd428145934592a3a8d5e7f03712be62f2db67d3c13
│                        │      │                   799938f26d68 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78660         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78663 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:927d6aa045fa44b398ab73ca49739b8ed2aac2e074dd7f3e2c14
│                        │      │                   f11c49710f9f 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-78663         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-94439 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:453ec8da44e0b03437a9f97ee8fe0ba9d0b332308a666a3fcfc0
│                        │      │                   0bbf091176f1 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-94440 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:a3485a45f240f8c25336ed0e35824b1716d0d6e3a6cebb8fcadb
│                        │      │                   3463641703c8 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:88189              
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:98502              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-94440         
│                        │      │                  https://bugzilla.redhat.com/2548336                           
│                        │      │                  https://bugzilla.redhat.com/2548344                           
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-88189.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-94448 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:dfdcea5b365691a95034c7fda626eeb4af29a2546f7d18711cc4
│                        │      │                   8f607e89db06 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97030 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:1e6f3e3c2939a6cdbed425a7c0a5e7d72556e73ee5d62217d6d0
│                        │      │                   11029098ce81 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97032 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:74ced020ae12723707697aefcc3d9e8a7e1245ca23fb9cd27891
│                        │      │                   650f0c2f6b1b 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:86203              
│                        │      │                  https://access.redhat.com/security/cve/CVE-2026-97032         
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-86203.html           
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
│                        │      ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                        │      │                  │         5c0fea7401b1d50864928 
│                        │      │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                        │      │                            8bdab2d53acfa3a6e7147 
│                        │      ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                        │      ├ DataSource       ╭ ID  : govulndb 
│                        │      │                  ├ Name: The Go Vulnerability Database 
│                        │      │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │      ├ Fingerprint     : sha256:077f3956b3581e57c1499b3bab5d8c97bb85392ea2cdb95207fd
│                        │      │                   7242d9a1c126 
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
│                        │      │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                        │      │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                               ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd
│                               │                  │         5c0fea7401b1d50864928 
│                               │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a
│                               │                            8bdab2d53acfa3a6e7147 
│                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-56857 
│                               ├ DataSource       ╭ ID  : govulndb 
│                               │                  ├ Name: The Go Vulnerability Database 
│                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                               ├ Fingerprint     : sha256:35ea0a03242dcf91d659f3e2ebcf281e774a47ba5f8c777776f3
│                               │                   ea795b96faed 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:dfec4beb2b96da49dbd8e0749689073b0784fabceac00eb8f8bdb
│                        │     │                   2f9ee309a0a 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:10da870debaff8647636be6384f5677e7833a0b0d77bcacbb8ecb
│                        │     │                   6c20df7b435 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:0b593f846f2a5f19d2c07e025bd1f82ca5467f32ccfe31f387fa2
│                              │                   c319c287549 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:f7be83d53f073583b872026e6f0e6604b8497d2745e1fe922882e
│                              │                   f0589fbf272 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:e1a78b962494ff69cc08e458cda46f55d9533c99f528b1073dbea
│                        │     │                   668e85809e0 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:8677053f1307f5b1d1c287ecc1bac6f4645dfe712f2087b0dac66
│                              │                   5e98b0cd5e8 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-21728 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:b80fe56dbf037ee77acc9b48a1e5b6fcf6973685ea7ed53cb6677
│                        │     │                   14e0c980004 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ SeveritySource  : ghsa 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-28377 
│                        │     ├ DataSource       ╭ ID  : ghsa 
│                        │     │                  ├ Name: GitHub Security Advisory Go 
│                        │     │                  ╰ URL : https://github.com/advisories?query=type%3Areviewed+e
│                        │     │                          cosystem%3Ago 
│                        │     ├ Fingerprint     : sha256:f52d0997997df393faedf11b8dbe09063acfd1099866179d7bffe
│                        │     │                   dd60f2d5f26 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-78661 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:4371c91e60d616c82880c476c7c0091548f0bc55edfc82eb15d99
│                        │     │                   624da251dca 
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
│                        │     ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                        │     │                  │         c0fea7401b1d50864928 
│                        │     │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                        │     │                            bdab2d53acfa3a6e7147 
│                        │     ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97045 
│                        │     ├ DataSource       ╭ ID  : govulndb 
│                        │     │                  ├ Name: The Go Vulnerability Database 
│                        │     │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                        │     ├ Fingerprint     : sha256:eefa517a7bb2387858156d435f7c97044dbe2d04529d35e07cd70
│                        │     │                   6da8084b6c1 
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
│                              ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
│                              │                  │         c0fea7401b1d50864928 
│                              │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
│                              │                            bdab2d53acfa3a6e7147 
│                              ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
│                              ├ DataSource       ╭ ID  : govulndb 
│                              │                  ├ Name: The Go Vulnerability Database 
│                              │                  ╰ URL : https://pkg.go.dev/vuln/ 
│                              ├ Fingerprint     : sha256:000ed7762b61ee909d951257dbbc774d98d643ef94bc70c2c5532
│                              │                   6cedf9ead70 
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
│                              │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
│                              │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
                               ├ Layer            ╭ Digest: sha256:e36d8d3876ae562e7bc515e3d83008c1bf9a7af30dd5
                               │                  │         c0fea7401b1d50864928 
                               │                  ╰ DiffID: sha256:b3c24209c1a17d9d9180794e052edbb8afc9f14718a8
                               │                            bdab2d53acfa3a6e7147 
                               ├ PrimaryURL      : https://avd.aquasec.com/nvd/cve-2026-97054 
                               ├ DataSource       ╭ ID  : govulndb 
                               │                  ├ Name: The Go Vulnerability Database 
                               │                  ╰ URL : https://pkg.go.dev/vuln/ 
                               ├ Fingerprint     : sha256:bfe12822bdd011b1243f1e3e48977dc38e07edc2ec15016a55135
                               │                   2363f54db82 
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
                               │                  https://access.redhat.com/errata/RHSA-2026:102592            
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
                               │                  https://errata.almalinux.org/8/ALSA-2026-102592.html         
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
