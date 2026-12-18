"""Shared helpers for the OALP tests: the repository paths, the two rule files, and the way oalp.py applies
them to one log column.

oalp.py matches each space-separated column on its own:
  1. default_filter.json on the raw column, lower-cased (phpIDS);
  2. if no default rule matched: with -d, Web_Log_Deobfuscate decodes the column (deobfuscateEncoding), quote
     characters, newlines and "\\rz" are removed, and custom_filter.json runs on it, lower-cased (customIDS).
The first rule that matches is logged, once per line. classify() mirrors that; test_oalp_cli.py runs oalp.py itself
to check the mirror against the real thing."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from Web_Log_Deobfuscate import Deobfuscate_Web_Log as D  # noqa: E402

DEFAULT_FILTER = os.path.join(ROOT, "default_filter.json")
CUSTOM_FILTER = os.path.join(ROOT, "custom_filter.json")

# the rules added in 2026-12 (IIS / NemesIIS, then the attack families internet-facing IIS logs showed the rules missed),
# at the top of each file so their labels win over the generic rules
NEW_DEFAULT = [str(i) for i in range(82, 109)]
NEW_CUSTOM = [str(i) for i in range(5086, 5097)]
NEW = set(NEW_DEFAULT) | set(NEW_CUSTOM)


def load_filters(path):
    """[(id, compiled rule, entry)] in file order."""
    with open(path, encoding="utf-8") as f:
        return [(x["id"], re.compile(x["rule"]), x) for x in json.load(f)["filters"]["filter"]]


DEFAULT = load_filters(DEFAULT_FILTER)
CUSTOM = load_filters(CUSTOM_FILTER)


def deobfuscate_encoding(line):
    """oalp.py's deobfuscateEncoding."""
    if line[:1] == "+" and line.replace("+", "").replace("]", "").isnumeric():
        return line  # time zone
    s = D.replaceChar(D.urldecode(line))
    s = D.urldecode(s)  # second pass for things like %2520
    s = D.replaceUnicodeChar(s)
    s = D.HexDecode(s, "0x")
    return D.HexDecode(s, "0X")


def first_match(rules, text):
    for rid, rx, _ in rules:
        if rx.search(text):
            return rid
    return None


def detect(column, deobfuscate=True):
    """(rule id, text oalp.py logs) for one column (-p, -d unless deobfuscate is False), or None. A default rule
    logs the raw column; a custom rule logs the column as it checked it (decoded, lower-cased)."""
    rid = first_match(DEFAULT, column.lower())
    if rid:
        return rid, column
    col = deobfuscate_encoding(column) if deobfuscate else column
    col = col.replace('"', "").replace("\n", "").replace("\rz", "").lower()
    rid = first_match(CUSTOM, col)
    return (rid, col) if rid else None


def classify(column, deobfuscate=True):
    """The id of the rule oalp.py logs for one column, or None."""
    found = detect(column, deobfuscate)
    return found[0] if found else None


def detect_line(columns):
    """(rule id, logged text) for one log line, or None: oalp.py stops at the first column a rule matches."""
    for column in columns:
        found = detect(column)
        if found:
            return found
    return None


# --- test data ----------------------------------------------------------------------------------------
WINSXS = ("/Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d/"
          "default.aspx")
PAD = "/..." * 8

# (column as IIS logs it, rule oalp.py should log). NemesIIS details from Unit 42, Huntress, ThreatDefence and
# Field Effect (December 2026); IIS writes spaces as "+".
ATTACK = [
    # default_filter.json, raw column
    ("/:”,1)" + PAD + WINSXS, "82"),
    ("/:?,1)" + PAD + WINSXS, "82"),                                    # quote logged as ?
    ("/:%E2%80%9D,1)" + PAD + WINSXS, "82"),
    ("/%3A%E2%80%9D%2C1%29/x", "82"),
    (PAD + WINSXS, "83"),
    ("/(X(A))/x/y.aspx", "85"),
    ("/%28X%28A%29%29/x", "85"),
    ("/a/.../.../.../b.aspx", "86"),
    ("/%2E%2E%2E/%2E%2E%2E/x", "86"),
    ("/x”Shared+Sub+New()+HttpContext.Current.Response.Write(1) ", "84"),
    ("/x/%23Const+P=1", "84"),
    ("/x/#If+P=0+Then", "84"),
    ("/x/Sub+R(__ctrl)", "84"),
    ("/x/#EndIf", "84"),
    ("/x%E2%80%9D,abc%E2%80%A8z", "87"),
    ("/x%EF%BC%82abc%E2%80%A9z", "87"),
    ("/x%u201Dabc%u2028z", "87"),
    ("/x“abc z", "87"),
    ("cmd=cmd+/c+whoami%26echo+RCE:%26set+/a+5-1", "88"),
    ("c=cmd.exe+/c+echo+HG1a2b3c4d+%26%26+whoami", "88"),
    ("x=NEMESIIS-RCE:1", "88"),
    ("c=cmd+/c+whoami|echo+RCE:1", "88"),                               # a "|" in the logged text
    ("/aspnet_client/system_web/_vti_1a2b3c.aspx", "89"),
    ("/App_Start/_vti_0f0f0f.ashx", "89"),
    ("/default_jsbg.ashx", "89"),
    ("/w1a2b3c4d.aspx", "89"),
    ("/sh.aspx", "89"),
    ("/o_a1B2c3.txt", "89"),
    ("/upload/x.q7x", "89"),
    ("/WEB~1.CON", "90"),
    ("/app/web~1.con", "90"),
    ("/*~1*/a.aspx", "91"),
    ("/PROGRA~1/", "91"),
    ("/a/..%3Fb", "92"),
    ("/" + "a" * 270, "93"),
    # custom_filter.json, only after Web_Log_Deobfuscate
    ("/%57in%53xS/x/default.aspx", "5089"),
    ("/%53hared%20%53ub%20%4Eew", "5086"),
    ("/x%2523Const%2520P%253D1", "5086"),                               # double-encoded
    ("/x%2523Const%2520P%253d1", "5086"),                               # ... with lower-case hex
    ("/x%25E2%2580%259Dabc%25E2%2580%25A8", "5087"),                    # double-encoded quote / line separator
    ("/%253A%25E2%2580%259D%252C1%2529/x", "5088"),
    ("/a/%252E%252E%252E/%252E%252E%252E/b", "5090"),
    ("/%2528X%2528A%2529%2529/x", "5091"),
    ("q=cmd%20/c%20powershell%20-nop", "5092"),
    ("q=powershell+-EncodedCommand+SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "5092"),
    ("/app/%2557EB~1.CON", "5093"),
    # as attackers sent NemesIIS in December 2026: IIS logs the stem decoded, with the line
    # separators between the VB statements, after any path segment, with full-width quotes and ,&O1)
    ("/owa/:\u201d,1)\u2028#If+P=0\u2028End+Sub\u2028Shared+Sub+New\u2028Dim+r=HttpContext.Current.Response"
     "\u2028r.Write(\u201cNEMESIIS-R\u201d)\u2028r.Write(\u201cCE:\u201d)", "82"),
    ("/rdweb/:\uff02,1)\u2029#If+P=0\u2029End+Sub\u2029Shared+Sub+New\u2029Dim+r=HttpContext.Current.Response"
     "\u2029r.AppendHeader(\u201cX-NemesIIS\u201d,\u201c97796a6c\u201d)", "82"),
    ("/microsoft-server-activesync/:\u201d,&O1)\u2029#If+P=0\u2029End+Sub\u2029Shared+Sub+New", "82"),
    ("/yFjgTy:\u201d,1)\u2028#If+P=0\u2028End+Sub\u2028Shared+Sub+New\u2028Dim+o=CreateObject(\u201cWScript.Shell"
     "\u201d).Exec(HttpContext.Current.Request.Headers(\u201cX-Cmd\u201d))", "82"),
    ("/x/Dim+o=CreateObject(\u201cWScript.Shell\u201d).Exec(1)", "84"),
    ("Mozilla/5.0+(compatible;+nemesiis-go/1.0)", "94"),
    ("nemesiis-cve-2026-142748-c/1.0", "94"),
    ("Mozilla/5.0+(compatible;+rdwebcount/1.0)", "94"),
    ("Mozilla/5.0+(compatible;+owascan/1.0)", "94"),
    ('/a"b.aspx', "95"),
    ("/nms_probe_672907.aspx", "95"),
    ("/nms_scheme_351010.aspx", "95"),
    ("uri=http%253A%252F%252F169.254.169.254%252Flatest%252Fmeta-data", "96"),
    ("url=http://metadata.google.internal/computeMetadata/v1/", "96"),
    ("/trace.axd", "97"),
    ("/elmah.axd", "97"),
    ("/SetupWizard.aspx/", "97"),
    ("/Bin/ScreenConnect.ClientSetup.msi", "97"),
    ("@test.com/owa/?&Email=autodiscover/autodiscover.json%3F@test.com", "97"),
    ("/Telerik.Web.UI.WebResource.axd", "98"),
    ("/Providers/HtmlEditorProviders/Telerik/Telerik.Web.UI.DialogHandler.aspx", "98"),
    ("/alfacgiapi/perl.alfa", "99"),
    ("/ALFA_DATA/alfacgiapi/bash.alfa", "99"),
    ("/wso.php", "99"),
    ("/.well-known/acme-challenge/xmrlpc.php", "99"),
    ("/shell.aspx", "99"),
    ("/_ignition/execute-solution", "100"),
    ("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "100"),
    ("/actuator/env", "100"),
    ("/developmentserver/metadatauploader", "100"),
    ("/+CSCOE+/logon.html", "100"),
    ("/_cat/indices", "100"),
    ("s=index/think%5Capp/invokefunction&function=call_user_func_array&vars[0]=phpinfo&vars[1][]=1", "100"),
    ("/.env", "101"),
    ("/..%2F..%2F..%2F..%2F..%2Fvar/www/.env", "101"),
    ("/%2f/server/.env", "101"),
    ("/assets../.git/config", "101"),
    ("/.vscode/sftp.json", "101"),
    ("/web.config", "101"),
    ("/.git-credentials", "101"),
    ("/.gcloud/application_default_credentials.json", "101"),
    ("/.terraform/credentials.tfrc.json", "101"),
    ("/.env.production", "101"),
    ("/WEB-INF", "101"),
    ("/mcp", "102"),
    ("/v1/models", "102"),
    ("Mozilla/5.0+(compatible;+Nmap+Scripting+Engine;+https://nmap.org/book/nse.html)", "103"),
    ("sqlmap/1.8.2#stable+(https://sqlmap.org)", "103"),
    ("masscan/1.3+(https://github.com/robertdavidgraham/masscan)", "103"),
    ("127.0.0.1,+127.0.0.1,+203.0.113.29", "104"),                    # a forged X-Forwarded-For
    # more forms seen in December 2026
    ("/(X(A))/:AAA\u201d,1)\u2028#If+P=0\u2028End+Sub\u2028Shared+Sub+New\u2028Dim+r=HttpContext.Current.Response", "82"),
    ("/(X(A))/:\u201d,&H1)\u2029#If+P=0\u2029End+Sub\u2029Shared+Sub+New", "82"),
    ("/(S(A))/x/default.aspx", "85"),
    ("/(F(A))/", "85"),
    ("/nemesiis-scope-ankjyjxb.aspx", "94"),
    ("Mozilla/5.0+(NemesIIS)", "94"),
    ("/owa/auth/x.js", "97"),
    ("/ecp/y.js", "97"),
    ("/_layouts/15/spinstall0.aspx", "97"),
    ("/_layouts/15/debug_dev.js", "97"),
    ("/Install/InstallWizard.aspx", "97"),
    ("a=a@edu.edu/ews/exchange.asmx", "97"),                           # ProxyShell, autodiscover.json's query
    ("@zdi/Powershell", "97"),
    ("/SDK/webLanguage", "100"),
    ("/invoker/JMXInvokerServlet", "100"),
    ("/manager/html", "100"),
    ("/mifs/user/login.jsp", "100"),
    ("/spaces/viewdefaultdecorator.action", "100"),
    ("/phpMyAdmin/scripts/setup.php", "100"),
    ("/appGet.cgi", "100"),
    ("/remote/login", "100"),
    ("/dana-na/nc/nc_gina_ver.txt", "100"),
    ("/global-protect/prelogin.esp", "100"),
    ("/appsettings.json", "101"),
    ("/appsettings.Production.json", "101"),
    ("/.env~", "101"),
    ("/.env.production.local", "101"),
    ("/docker-compose.yml", "101"),
    ("/_vti_pvt/service.cnf", "101"),
    ("/phpinfo.php", "101"),
    ("/_profiler/phpinfo", "101"),
    ("/solr/admin/info/system", "100"),
    ("/geoserver/web/", "100"),
    ("/cs/Satellite", "100"),
    ("/mics/login.jsp", "100"),
    ("/api/mcp", "102"),
    ("iis2bleed-poc/1.0", "105"),
    ("iis2bleed-audit/2.0", "105"),
    ("ll|'|'|SGFjS2VkX0FCQ0Q=|'|'|WIN-TEST|'|'|User|'|'|24-01-01|'|'||'|'|Win", "106"),    # an njRAT check-in
    ("t3", "107"),
    ("CONNECT", "108"),
    ("/x%6Eemesiis-check", "5094"),
    ("url=http%253A%252F%252F169%252E254%252E169%252E254%252F", "96"),          # double-encoded dots
    ("x=%31%36%39.254.169.254", "5095"),
    ("/%2Eenv", "5096"),
]

# %u escapes not followed by four hex digits: Web_Log_Deobfuscate raised UnicodeDecodeError on these before 2026-12,
# which oalp.py takes for a file that is not UTF-8
SHORT_U_ESCAPES = ["/a%u12", "q=abc%u"]

# columns of ordinary traffic: none of the 2026-12 rules may label them
BENIGN = [
    "/", "/Content/site.css", "/scripts/jquery-3.7.1.min.js", "/Default.aspx", "/x.aspx",
    "/(S(lit3py55t21z5v55vlm25s55))/default.aspx",                     # a real cookieless session
    "/(A(Uc2B9JXVzZXIBAAAAAAAAAAAA))/login.aspx",                       # a real anonymous-ID token
    "/owa/auth/logon.aspx", "/owa/auth/15.2.1544/themes/resources/logon.css", "/ecp/default.aspx",
    "/_layouts/15/start.aspx", "/manager", "/remote/", "/api/mcp/tools", "/install/", "/appsettings", "/t3",
    "/env", "/info", "/docs/info.html", "/geo/", "/environment/", "/git/config", "/upload.php", "/wp-content/plugins/sh.php", "/sse/stream",
    "/v1/models/gpt", "/api/actuator", "/axd.aspx", "/WebResource.axd", "/ScriptResource.axd",
    "/autodiscover/autodiscover.json", "/api/v1/sharedsubscriptions/new", "/_vti_bin/owssvr.dll",
    "/_vti_inf.html", "/o_auth.txt", "/swagger/index.html", "/" + "a/" * 100,
    "q=shared+subscriptions+new", "lang=c%23&level=if", "param=-encoding+utf8",
    "/lookup?vendor=Microsoft&name=Trojan:Win32/Wacatac.B!ml",
    "service=WFS&valueReference=exec(java.lang.Runtime.getRuntime(),%27wget%20-qO-%27)",
    "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64;+rv:137.0)+Gecko/20100101+Firefox/137.0",
    "Mozilla/5.0+(compatible;+Googlebot/2.1;++http://www.google.com/bot.html)",
    "Mozilla/5.0+(Macintosh;+Intel+Mac+OS+X+10_15_7)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/120.0.0.0+"
    "Safari/537.36+ExampleProxy/9.4",
    "::1", "127.0.0.1", "203.0.113.29", "203.0.113.5,+198.51.100.7", "/.well-known/security.txt", "/Dockerfile.txt",
    "https://example.com/a/b?c=d", "2026-12-09", "00:01:25", "192.0.2.20", "GET", "443", "-", "200",
]

# lookup queries carrying antivirus detection names that generic rules took for attacks until 2026-12: rule 27 (name=Trojan:
# as a URI scheme), 5082 (=Exploit as exp), 22 (=Windows as =window), 32 (.onxjs&ApiKey= as an event handler)
DETECTION_NAME_QUERIES = [
    "name=Trojan:Win32/TrickBot.GA!MTB&ApiKey=0123456789ABCD",
    "name=PWS:Win32/Fareit.AL!MTB&ApiKey=0123456789ABCD",
    "name=Trojan%3AWin32%2FEmotet.ADY!MTB",
    "name=Exploit-Generic.src&apikey=0123456789abcd",
    "name=exploit.exp/pidief.kjd&apikey=0123456789abcd",
    "name=Windows%20Kernel%20Tools",
    "name=Trojan.TR/AD.Teerac.onxjs&ApiKey=0123456789ABCD",
    "name=Rowhammer.A&ApiKey=0123456789ABCD",
    "name=a%20variant%20of%20Win32/NetTool.Masscan.B%20potentially%20unsafe&ApiKey=0123456789ABCD",
    "name=Masscan%20(PUA)",
]
