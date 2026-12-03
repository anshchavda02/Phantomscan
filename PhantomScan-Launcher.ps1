param()

$ErrorActionPreference = "Stop"
$Host.UI.RawUI.WindowTitle = "PhantomScan Launcher"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

# Ensure PYTHONPATH contains repository root and modules folder
$ModulesDir = Join-Path $Root "modules"
if ($env:PYTHONPATH) {
    $env:PYTHONPATH = "$Root;$ModulesDir;$env:PYTHONPATH"
} else {
    $env:PYTHONPATH = "$Root;$ModulesDir"
}

# Automatically use pure-Python aiohttp/websockets mode when Windows Smart App Control is enforced
try {
    $ciPolicy = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -Name "VerifiedAndReputablePolicyState" -ErrorAction SilentlyContinue
    if ($ciPolicy -and $ciPolicy.VerifiedAndReputablePolicyState -eq 1) {
        $env:AIOHTTP_NO_EXTENSIONS = "1"
        $env:YARL_NO_EXTENSIONS = "1"
        $env:MULTIDICT_NO_EXTENSIONS = "1"
        $env:PROPCACHE_NO_EXTENSIONS = "1"
    }
} catch {}

$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$Python = if (Test-Path -LiteralPath $VenvPython) { $VenvPython } else { "python" }
$Cli = Join-Path $Root "phantomscan.py"
$Reports = Join-Path $Root "reports"
$Logs = Join-Path $Root "logs"

function Write-AsciiLogo {
    $logo = @'
  ____  _                 _                  ____                  
 |  _ \| |__   __ _ _ __ | |_ ___  _ __ ___ / ___|  ___ __ _ _ __  
 | |_) | '_ \ / _` | '_ \| __/ _ \| '_ ` _ \\___ \ / __/ _` | '_ \ 
 |  __/| | | | (_| | | | | || (_) | | | | | |___) | (_| (_| | | | |
 |_|   |_| |_|\__,_|_| |_|\__\___/|_| |_| |_|____/ \___\__,_|_| |_|
'@
    Write-Host $logo -ForegroundColor Cyan
    Write-Host ""
    Write-Host "                    Scan Smart. Stay Secure." -ForegroundColor DarkCyan
    Write-Host ""
}

function Write-Title {
    param([bool]$Clear = $false)
    if ($Clear) {
        Clear-Host
    }
    Write-AsciiLogo
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host " PhantomScan 2.4.0 - Authorized Security Assessment" -ForegroundColor White
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host "Use only on systems you own or have written authorization to test." -ForegroundColor Yellow
    Write-Host ""
}

function Wait-UserReturn {
    param([string]$Message = "Press Enter to return to the menu")
    Write-Host ""
    try {
        while ([Console]::KeyAvailable) {
            $null = [Console]::ReadKey($true)
        }
    } catch {}
    Read-Host $Message
}

function Read-Choice {
    param(
        [string]$Prompt,
        [string[]]$Allowed,
        [string]$Default
    )
    while ($true) {
        $value = Read-Host "$Prompt [$Default]"
        if ([string]::IsNullOrWhiteSpace($value)) {
            return $Default
        }
        if ($Allowed -contains $value) {
            return $value
        }
        Write-Host "Choose one of: $($Allowed -join ', ')" -ForegroundColor Yellow
    }
}

function Read-YesNo {
    param(
        [string]$Prompt,
        [bool]$Default = $true
    )
    $suffix = if ($Default) { "Y/n" } else { "y/N" }
    while ($true) {
        $value = Read-Host "$Prompt [$suffix]"
        if ([string]::IsNullOrWhiteSpace($value)) {
            return $Default
        }
        switch ($value.ToLowerInvariant()) {
            "y" { return $true }
            "yes" { return $true }
            "n" { return $false }
            "no" { return $false }
            default { Write-Host "Please enter y or n." -ForegroundColor Yellow }
        }
    }
}

function Get-NewestHtmlReport {
    param([datetime]$StartedAt)
    if (-not (Test-Path -LiteralPath $Reports)) {
        return $null
    }
    return Get-ChildItem -LiteralPath $Reports -Filter "*.html" |
        Where-Object { $_.LastWriteTime -ge $StartedAt } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

function Get-NewestSarifReport {
    param([datetime]$StartedAt)
    if (-not (Test-Path -LiteralPath $Reports)) {
        return $null
    }
    return Get-ChildItem -LiteralPath $Reports -Filter "*.sarif.json" |
        Where-Object { $_.LastWriteTime -ge $StartedAt } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

function Get-NewestPdfReport {
    param([datetime]$StartedAt)
    if (-not (Test-Path -LiteralPath $Reports)) {
        return $null
    }
    return Get-ChildItem -LiteralPath $Reports -Filter "*.pdf" |
        Where-Object { $_.LastWriteTime -ge $StartedAt } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

function Get-NewestLogFile {
    param([datetime]$StartedAt)
    if (-not (Test-Path -LiteralPath $Logs)) {
        return $null
    }
    $file = Get-ChildItem -LiteralPath $Logs -Filter "*.log" |
        Where-Object { $_.LastWriteTime -ge $StartedAt.AddSeconds(-30) } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($null -eq $file) {
        $file = Get-ChildItem -LiteralPath $Logs -Filter "*.log" |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
    }
    return $file
}

function Show-ScanLog {
    param([datetime]$StartedAt)
    try {
        $logFile = Get-NewestLogFile -StartedAt $StartedAt
        if ($null -ne $logFile -and (Test-Path -LiteralPath $logFile.FullName)) {
            Write-Host ""
            Write-Host "============================================================" -ForegroundColor DarkCyan
            Write-Host " SCAN EXECUTION LOG: $($logFile.Name)" -ForegroundColor White
            Write-Host "============================================================" -ForegroundColor DarkCyan
            $lines = Get-Content -LiteralPath $logFile.FullName -Encoding UTF8 -ErrorAction SilentlyContinue
            if ($null -ne $lines -and $lines.Count -gt 0) {
                foreach ($line in $lines) {
                    if ($line -match "\[CRITICAL\]|\[ERROR\]") {
                        Write-Host $line -ForegroundColor Red
                    } elseif ($line -match "\[WARNING\]|\[WARN\]") {
                        Write-Host $line -ForegroundColor Yellow
                    } elseif ($line -match "\[INFO\]") {
                        Write-Host $line -ForegroundColor Cyan
                    } elseif ($line -match "\[DEBUG\]") {
                        Write-Host $line -ForegroundColor DarkGray
                    } else {
                        Write-Host $line -ForegroundColor Gray
                    }
                }
            } else {
                Write-Host "(Log file is currently empty)" -ForegroundColor DarkGray
            }
            Write-Host "============================================================" -ForegroundColor DarkCyan
            Write-Host "Log saved: $($logFile.FullName)" -ForegroundColor DarkCyan
        } else {
            Write-Host "No log file found for this scan." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "Notice: Unable to render log file in terminal: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

$isFirstRun = $true
while ($true) {
    Write-Title -Clear $isFirstRun
    $isFirstRun = $false
    Write-Host "Scan & Assessment Options:" -ForegroundColor White
    Write-Host "--------------------------" -ForegroundColor DarkGray
    Write-Host "  1. Passive scan        Safe DNS/email checks & Deep Web Analysis"
    Write-Host "  2. Quick scan          Optimized (<20s) Tier-0 Recon + Top 100 Port Scan + Basic TLS"
    Write-Host "  3. Full scan           Deep Web + Concurrent Go Portscan + Rust TLS Inspection"
    Write-Host "  4. API scan            API-focused HTTP analysis without web crawling"
    Write-Host "  5. Network scan        Intensive Go Portscanner focused profile"
    Write-Host "  6. Advanced scan       Run 40+ advanced security modules (Logic, IDOR, AI Security, Takeover, PII, etc.)"
    Write-Host "  7. Deep scan           Comprehensive All-in-One: Full Recon + Deep Crawling + Top 1000 Ports + All 40+ Security Modules"
    Write-Host "  8. AI App Security     Target AI-generated / vibe-coded & MCP web app vulns (Keys, RLS, MCP, Prompts, CRUD, .env)"
    Write-Host "  9. Local/Vulnerable    Tailored audit for local apps & vulnerable testbeds (Juice Shop, DVWA, WebGoat)"
    Write-Host " 10. Differential scan   Compare Staging vs Production security posture (--diff-env)"
    Write-Host " 11. Mobile API scan     Extract & test backend APIs from APK or IPA binaries"
    Write-Host " 12. Dependency check    Check project for Dependency Confusion risks (--check-deps)"
    Write-Host " 13. Merge scan reports  Deduplicate and merge multiple scan JSON files (--merge)"
    Write-Host " 14. Verification server Start local one-click remediation verification server (--serve-verify)"
    Write-Host " 15. Benchmark harness   Run detection benchmark suite against clean/vulnerable targets"
    Write-Host " 16. Engine health check Check polyglot engines (Go portscan, Rust TLS, Node/Playwright)"
    Write-Host " 17. Run test suite      Execute automated pytest suite and regression checks"
    Write-Host " 18. Custom profile      Select custom scan profile (owasp, bug-bounty, monitor, etc.)"
    Write-Host " 19. Proxy mode          Intercept traffic and feed to YAML Rules Engine"
    Write-Host " 20. Targeted Modules    Run specialized modules (SSL, CORS, Info Disclosure, Cookies, CVEs)"
    Write-Host " 21. Cache Management    Inspect scan cache, view hit rate, or purge cached targets"
    Write-Host " 22. Generate PDF Report Export publication-grade PDF report from existing scan"
    Write-Host " 23. CLI Help            Display full command-line help"
    Write-Host "  0. Exit"
    Write-Host ""

    $mode = Read-Choice "Select an option" @("0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23") "1"
    if ($mode -eq "0") {
        break
    }
    if ($mode -eq "23") {
        & $Python $Cli --help
        Wait-UserReturn
        continue
    }

    if ($mode -eq "22") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " EXPORT PUBLICATION-GRADE PDF REPORT" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host "Select an existing scan report to compile into a PDF:" -ForegroundColor Yellow
        Write-Host ""

        $jsonFiles = @()
        if (Test-Path -LiteralPath $Reports) {
            $jsonFiles = Get-ChildItem -LiteralPath $Reports -Filter "*.json" |
                Where-Object { -not $_.Name.EndsWith(".sarif.json") } |
                Sort-Object LastWriteTime -Descending |
                Select-Object -First 10
        }

        $selectedReportPath = $null
        if ($jsonFiles.Count -gt 0) {
            Write-Host "Recent Scan Reports:" -ForegroundColor Cyan
            for ($i = 0; $i -lt $jsonFiles.Count; $i++) {
                $idx = $i + 1
                $dateStr = $jsonFiles[$i].LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")
                Write-Host "  $idx. $($jsonFiles[$i].Name) ($dateStr)"
            }
            Write-Host "  C. Custom file path..."
            Write-Host ""

            $allowedChoices = @("C", "c") + (1..$jsonFiles.Count | ForEach-Object { "$_" })
            $repChoice = Read-Choice "Select a report" $allowedChoices "1"
            if ($repChoice.ToUpperInvariant() -eq "C") {
                $customPath = Read-Host "Enter path to JSON report file"
                if (-not [string]::IsNullOrWhiteSpace($customPath) -and (Test-Path -LiteralPath $customPath)) {
                    $selectedReportPath = (Resolve-Path $customPath).Path
                } else {
                    Write-Host "Report file not found." -ForegroundColor Yellow
                }
            } else {
                $selIdx = [int]$repChoice - 1
                $selectedReportPath = $jsonFiles[$selIdx].FullName
            }
        } else {
            $customPath = Read-Host "Enter path to JSON report file (e.g. reports/target.json)"
            if (-not [string]::IsNullOrWhiteSpace($customPath) -and (Test-Path -LiteralPath $customPath)) {
                $selectedReportPath = (Resolve-Path $customPath).Path
            } else {
                Write-Host "Report file not found." -ForegroundColor Yellow
            }
        }

        if ($null -ne $selectedReportPath) {
            $outPdf = [System.IO.Path]::ChangeExtension($selectedReportPath, ".pdf")
            Write-Host ""
            Write-Host "Generating PDF report from $selectedReportPath..." -ForegroundColor Green
            & $Python $Cli --json-to-pdf $selectedReportPath --pdf-out $outPdf
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $outPdf)) {
                Write-Host ""
                Write-Host "[+] PDF Report created: $outPdf" -ForegroundColor Green
                $openNow = Read-YesNo "Open PDF report now" $true
                if ($openNow) {
                    Start-Process -FilePath $outPdf
                }
            } else {
                Write-Host "[!] Failed to create PDF report." -ForegroundColor Red
            }
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "8") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " AI & VIBE-CODED APP SECURITY AUDIT" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        $target = Read-Host "Target domain or URL (e.g. https://myvibeapp.lovable.app)"
        if (-not [string]::IsNullOrWhiteSpace($target)) {
            $sourcePath = Read-Host "Optional local source code path for hybrid scan (press Enter to skip)"
            $aiArgs = @("--target", $target, "--modules", "ai_app_security", "--show-all")
            if (-not [string]::IsNullOrWhiteSpace($sourcePath)) {
                $aiArgs += @("--source-path", $sourcePath, "--check-slopsquatting")
            }
            $openHtml = Read-YesNo "Open HTML report in browser after scan" $true
            $requestPdf = Read-YesNo "Generate publication-grade PDF report" $true
            $openPdf = if ($requestPdf) { Read-YesNo "Open PDF report after scan" $false } else { $false }
            if ($requestPdf) {
                $aiArgs += "--pdf"
            }
            Write-Host ""
            Write-Host "Running scan: & `"$Python`" `"$Cli`" $($aiArgs -join ' ')" -ForegroundColor Cyan
            $startedAt = Get-Date
            try {
                & $Python $Cli @aiArgs
                $exitCode = $LASTEXITCODE
            } catch {
                Write-Host "Scan failed: $($_.Exception.Message)" -ForegroundColor Red
                $exitCode = 1
            }
            if ($exitCode -eq 0 -and $openHtml) {
                $html = Get-NewestHtmlReport -StartedAt $startedAt
                if ($null -ne $html) {
                    Write-Host "Opening HTML report: $($html.FullName)" -ForegroundColor Green
                    Start-Process -FilePath $html.FullName
                }
            }
            $pdf = Get-NewestPdfReport -StartedAt $startedAt
            if ($null -ne $pdf) {
                Write-Host "PDF report:     $($pdf.FullName)" -ForegroundColor Green
                if ($openPdf) {
                    Start-Process -FilePath $pdf.FullName
                }
            }
            Show-ScanLog -StartedAt $startedAt
        } else {
            Write-Host "No target entered." -ForegroundColor Yellow
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "9") {
        $target = Read-Host "Target URL for local/vulnerable app (e.g. http://localhost:3000 or http://testphp.vulnweb.com)"
        if ([string]::IsNullOrWhiteSpace($target)) {
            Write-Host "No target entered." -ForegroundColor Yellow
            Start-Sleep -Seconds 1
            continue
        }
        Write-Host "Select App Profile:" -ForegroundColor White
        Write-Host "  1. auto        (Auto-detect profile from response body & headers)"
        Write-Host "  2. juiceshop   (OWASP Juice Shop - Angular SPA / Node / SQLite)"
        Write-Host "  3. dvwa        (Damn Vulnerable Web App - PHP / MySQL)"
        Write-Host "  4. webgoat     (OWASP WebGoat - Java / Spring Boot)"
        Write-Host "  5. bwapp       (bWAPP - PHP / MySQL)"
        Write-Host "  6. vulnweb-php (Acunetix PHP test target - testphp.vulnweb.com)"
        Write-Host "  7. vulnweb-asp (Acunetix ASP.NET test target - testaspnet.vulnweb.com)"
        $appChoice = Read-Choice "Choose profile" @("1", "2", "3", "4", "5", "6", "7") "1"
        $appProfile = switch ($appChoice) {
            "1" { "auto" }
            "2" { "juiceshop" }
            "3" { "dvwa" }
            "4" { "webgoat" }
            "5" { "bwapp" }
            "6" { "vulnweb-php" }
            "7" { "vulnweb-asp" }
        }
        $scanProfile = Read-Choice "Scan profile" @("quick", "full", "advanced", "deep") "quick"
        $localArgs = @("--target", $target, "--app-profile", $appProfile, "--profile", $scanProfile)
        $useAdvanced = Read-YesNo "Enable all advanced vulnerability modules" ($scanProfile -in @("advanced", "deep"))
        if ($useAdvanced -and ($scanProfile -notin @("advanced", "deep"))) {
            $localArgs += "--advanced"
        }
        if ($scanProfile -eq "deep") {
            $localArgs += "--show-all"
        } elseif ($useAdvanced -or ($scanProfile -eq "advanced")) {
            $localArgs += "--show-medium"
        }
        $provideAuth = Read-YesNo "Provide authentication cookie/token for local app" $false
        if ($provideAuth) {
            $authCookie = Read-Host "Enter Auth Cookie (optional, press Enter to skip)"
            if (-not [string]::IsNullOrWhiteSpace($authCookie)) { $localArgs += @("--auth-cookie", $authCookie) }
            $authToken = Read-Host "Enter Auth Bearer Token (optional, press Enter to skip)"
            if (-not [string]::IsNullOrWhiteSpace($authToken)) { $localArgs += @("--auth-token", $authToken) }
        }
        $openHtml = Read-YesNo "Open HTML report in browser after scan" $true
        $requestPdf = Read-YesNo "Generate publication-grade PDF report" $true
        $openPdf = if ($requestPdf) { Read-YesNo "Open PDF report after scan" $false } else { $false }
        if ($requestPdf) {
            $localArgs += "--pdf"
        }
        Write-Host ""
        Write-Host "Running scan: & `"$Python`" `"$Cli`" $($localArgs -join ' ')" -ForegroundColor Cyan
        $startedAt = Get-Date
        try {
            & $Python $Cli @localArgs
            $exitCode = $LASTEXITCODE
        } catch {
            Write-Host "Scan failed: $($_.Exception.Message)" -ForegroundColor Red
            $exitCode = 1
        }
        if ($exitCode -eq 0 -and $openHtml) {
            $html = Get-NewestHtmlReport -StartedAt $startedAt
            if ($null -ne $html) {
                Write-Host "Opening HTML report: $($html.FullName)" -ForegroundColor Green
                Start-Process -FilePath $html.FullName
            }
        }
        $pdf = Get-NewestPdfReport -StartedAt $startedAt
        if ($null -ne $pdf) {
            Write-Host "PDF report:     $($pdf.FullName)" -ForegroundColor Green
            if ($openPdf) {
                Write-Host "Opening PDF report: $($pdf.FullName)" -ForegroundColor Green
                Start-Process -FilePath $pdf.FullName
            }
        }
        Show-ScanLog -StartedAt $startedAt
        Wait-UserReturn
        continue
    }

    if ($mode -eq "10") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " DIFFERENTIAL ENVIRONMENT SECURITY SCANNER (--diff-env)" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host "Compare Staging vs Production posture to catch deploy gaps & regressions." -ForegroundColor Yellow
        Write-Host "You can enter target URLs/domains or paths to existing JSON report files." -ForegroundColor Cyan
        Write-Host ""
        $staging = Read-Host "Staging target URL/domain or JSON report (e.g. staging.example.com)"
        $production = Read-Host "Production target URL/domain or JSON report (e.g. example.com)"
        if (-not [string]::IsNullOrWhiteSpace($staging) -and -not [string]::IsNullOrWhiteSpace($production)) {
            $startedAt = Get-Date
            & $Python $Cli --diff-env --staging $staging --production $production
            Show-ScanLog -StartedAt $startedAt
        } else {
            Write-Host "Both staging and production targets/reports are required." -ForegroundColor Yellow
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "11") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " MOBILE APP API EXTRACTOR & SECURITY ANALYZER" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        $path = Read-Host "Path to APK or IPA package file (e.g. app.apk or app.ipa)"
        if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path)) {
            $testApis = Read-YesNo "Actively test extracted API endpoints for security exposures" $true
            $mobArgs = if ($path.EndsWith(".apk")) { @("--mobile-apk", $path) } else { @("--mobile-ipa", $path) }
            if ($testApis) { $mobArgs += "--extract-apis" }
            $startedAt = Get-Date
            & $Python $Cli @mobArgs
            Show-ScanLog -StartedAt $startedAt
        } else {
            Write-Host "Package file not found: $path" -ForegroundColor Yellow
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "12") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " DEPENDENCY CONFUSION & SUPPLY CHAIN AUDIT (--check-deps)" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        $dir = Read-Host "Path to project directory [.]"
        if ([string]::IsNullOrWhiteSpace($dir)) { $dir = "." }
        $startedAt = Get-Date
        & $Python $Cli --check-deps $dir
        Show-ScanLog -StartedAt $startedAt
        Wait-UserReturn
        continue
    }

    if ($mode -eq "13") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " MERGE & DEDUPLICATE SCAN REPORTS (--merge)" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        $filesInput = Read-Host "Enter space-separated JSON report file paths"
        if (-not [string]::IsNullOrWhiteSpace($filesInput)) {
            $fileList = @($filesInput.Split(' ') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $startedAt = Get-Date
            & $Python $Cli --merge @fileList
            Show-ScanLog -StartedAt $startedAt
        } else {
            Write-Host "No files entered." -ForegroundColor Yellow
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "14") {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor DarkCyan
        Write-Host " REMEDIATION VERIFICATION SERVER (--serve-verify)" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor DarkCyan
        $port = Read-Host "Port for verification server [8420]"
        if ([string]::IsNullOrWhiteSpace($port)) { $port = "8420" }
        Write-Host "Starting remediation verification server on http://localhost:$port..." -ForegroundColor Green
        & $Python $Cli --serve-verify --verify-port $port
        Wait-UserReturn
        continue
    }

    if ($mode -eq "15") {
        Write-Host "Select Benchmark Suite:" -ForegroundColor White
        Write-Host "  1. Clean targets (example.com, httpbin.org) - Verifies zero false positives"
        Write-Host "  2. Vulnerable targets (testphp.vulnweb.com, testaspnet.vulnweb.com)"
        Write-Host "  3. Custom target (e.g. http://localhost:3000)"
        $bmChoice = Read-Choice "Choose suite" @("1", "2", "3") "1"
        $bmScript = Join-Path $Root "scripts\benchmark.py"
        if (-not (Test-Path -LiteralPath $bmScript)) {
            Write-Host "Benchmark script not found: $bmScript" -ForegroundColor Red
            Wait-UserReturn
            continue
        }
        $bmArgs = @($bmScript)
        if ($bmChoice -eq "1") {
            $bmArgs += @("--suite", "clean")
        } elseif ($bmChoice -eq "2") {
            $bmArgs += @("--suite", "vulnerable", "--confirm-authorized")
        } else {
            $bmTarget = Read-Host "Enter target URL"
            if ([string]::IsNullOrWhiteSpace($bmTarget)) {
                Write-Host "No target entered." -ForegroundColor Yellow
                continue
            }
            $bmArgs += @("--target", $bmTarget)
        }
        Write-Host "Running benchmark harness..." -ForegroundColor Green
        & $Python @bmArgs
        Wait-UserReturn
        continue
    }

    if ($mode -eq "16") {
        Write-Host "Checking polyglot engines and dependencies..." -ForegroundColor Green
        & $Python $Cli --check-engines
        Wait-UserReturn
        continue
    }

    if ($mode -eq "17") {
        Write-Host "Select Test Suite:" -ForegroundColor White
        Write-Host "  1. Full test suite (571 unit & integration tests)"
        Write-Host "  2. False positive regression tests"
        Write-Host "  3. Polyglot engine integration tests (Go, Rust, Node)"
        Write-Host "  4. Python regression verification script (live network validation)"
        Write-Host "  5. Hardened engine test suite (tests/test_engine_hardening.py)"
        Write-Host "  6. Audit fixes & capability upgrades suite (test_audit_fixes_and_enhancements.py)"
        Write-Host "  7. Node.js browser engine unit tests"
        Write-Host "  8. 2025-2026 CVE, MCP & supply chain suite (test_cve_2025_2026_updates.py)"
        $tChoice = Read-Choice "Choose test suite" @("1", "2", "3", "4", "5", "6", "7", "8") "1"
        switch ($tChoice) {
            "1" {
                Write-Host "Running pytest across all test suites..." -ForegroundColor Cyan
                & $Python -m pytest tests/ -v --tb=short
            }
            "2" {
                Write-Host "Running false-positive regression suite..." -ForegroundColor Cyan
                & $Python -m pytest tests/false_positive_regression/ -v
            }
            "3" {
                Write-Host "Running polyglot engine integration tests..." -ForegroundColor Cyan
                & $Python -m pytest tests/python/test_engines_polyglot.py -v
            }
            "4" {
                $vScript = Join-Path $Root "scripts\verify_no_regressions.py"
                Write-Host "Running live regression verification script..." -ForegroundColor Cyan
                & $Python $vScript
            }
            "5" {
                Write-Host "Running hardened engine tests..." -ForegroundColor Cyan
                & $Python -m pytest tests/test_engine_hardening.py -v --tb=short
            }
            "6" {
                Write-Host "Running audit fixes & enhancements regression suite..." -ForegroundColor Cyan
                & $Python -m pytest tests/python/test_audit_fixes_and_enhancements.py -v --tb=short
            }
            "7" {
                Write-Host "Running Node.js browser engine tests..." -ForegroundColor Cyan
                Push-Location (Join-Path $Root "engines\node")
                try { node --test browser_engine.test.js } finally { Pop-Location }
            }
            "8" {
                Write-Host "Running 2025-2026 CVE, MCP & supply chain tests..." -ForegroundColor Cyan
                & $Python -m pytest tests/test_cve_2025_2026_updates.py -v --tb=short
            }
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "20") {
        Write-Host "Select Specialized Security Suite or Modules:" -ForegroundColor White
        Write-Host "  1. SSL/TLS Certificate & Cipher Analyzer   (--modules ssl_analyzer)"
        Write-Host "  2. CORS Misconfiguration Engine            (--modules cors_analyzer)"
        Write-Host "  3. Information Disclosure & Traces Hunter  (--modules info_disclosure)"
        Write-Host "  4. Cookie Security & Flags Analyzer        (--modules cookie_analyzer)"
        Write-Host "  5. Known Vulnerabilities (CVE) Engine      (--modules cve_engine) [2025-2026 CVEs]"
        Write-Host "  6. ALL 5 Specialized Passive/Config Suites (ssl, cors, info, cookies, cve)"
        Write-Host "  7. Injection & RCE Suite                   (sqli, xss, ssti, path_traversal, oob)"
        Write-Host "  8. API & Auth Suite                        (jwt_oauth, idor, graphql, websocket, ssrf, race)"
        Write-Host "  9. AI & Supply Chain Suite                 (ai_app_security, supply_chain, dep_confusion)"
        Write-Host " 10. Custom comma-separated modules..."
        $modChoice = Read-Choice "Choose suite/module" @("1", "2", "3", "4", "5", "6", "7", "8", "9", "10") "6"
        $selectedMods = switch ($modChoice) {
            "1" { "ssl_analyzer" }
            "2" { "cors_analyzer" }
            "3" { "info_disclosure" }
            "4" { "cookie_analyzer" }
            "5" { "cve_engine" }
            "6" { "ssl_analyzer,cors_analyzer,info_disclosure,cookie_analyzer,cve_engine" }
            "7" { "sqli_detector,xss_scanner,ssti_detector,path_traversal,oob_detector" }
            "8" { "jwt_oauth,idor,graphql,websocket,ssrf,race_condition,cors_analyzer" }
            "9" { "ai_app_security,supply_chain,dep_confusion" }
            "10" { Read-Host "Enter comma-separated module names" }
        }
        $target = Read-Host "Target domain or URL (e.g. https://example.com)"
        if (-not [string]::IsNullOrWhiteSpace($target) -and -not [string]::IsNullOrWhiteSpace($selectedMods)) {
            $modArgs = @("--target", $target, "--modules", $selectedMods, "--show-all")
            $provideAuth = Read-YesNo "Provide authentication cookie/token" $false
            if ($provideAuth) {
                $authCookie = Read-Host "Enter Auth Cookie (optional, press Enter to skip)"
                if (-not [string]::IsNullOrWhiteSpace($authCookie)) { $modArgs += @("--auth-cookie", $authCookie) }
                $authToken = Read-Host "Enter Auth Bearer Token (optional, press Enter to skip)"
                if (-not [string]::IsNullOrWhiteSpace($authToken)) { $modArgs += @("--auth-token", $authToken) }
            }
            $openHtml = Read-YesNo "Open HTML report in browser after scan" $true
            $requestPdf = Read-YesNo "Generate publication-grade PDF report" $true
            $openPdf = if ($requestPdf) { Read-YesNo "Open PDF report after scan" $false } else { $false }
            if ($requestPdf) {
                $modArgs += "--pdf"
            }
            Write-Host ""
            Write-Host "Running targeted scan: & `"$Python`" `"$Cli`" $($modArgs -join ' ')" -ForegroundColor Cyan
            $startedAt = Get-Date
            try {
                & $Python $Cli @modArgs
                $exitCode = $LASTEXITCODE
            } catch {
                Write-Host "Scan failed: $($_.Exception.Message)" -ForegroundColor Red
                $exitCode = 1
            }
            if ($exitCode -eq 0 -and $openHtml) {
                $html = Get-NewestHtmlReport -StartedAt $startedAt
                if ($null -ne $html) {
                    Write-Host "Opening HTML report: $($html.FullName)" -ForegroundColor Green
                    Start-Process -FilePath $html.FullName
                }
            }
            $pdf = Get-NewestPdfReport -StartedAt $startedAt
            if ($null -ne $pdf) {
                Write-Host "PDF report:     $($pdf.FullName)" -ForegroundColor Green
                if ($openPdf) {
                    Start-Process -FilePath $pdf.FullName
                }
            }
            Show-ScanLog -StartedAt $startedAt
        } else {
            Write-Host "No target entered." -ForegroundColor Yellow
        }
        Wait-UserReturn
        continue
    }

    if ($mode -eq "21") {
        Write-Host "Scan Cache Management:" -ForegroundColor White
        $cacheFiles = @(
            (Join-Path $Root "data\scan_cache.sqlite3"),
            (Join-Path $Root "phantomscan.sqlite3")
        )
        foreach ($cf in $cacheFiles) {
            if (Test-Path -LiteralPath $cf) {
                $item = Get-Item -LiteralPath $cf
                $sizeKb = [math]::Round($item.Length / 1KB, 1)
                Write-Host "  Cache DB found: $cf ($sizeKb KB, modified $($item.LastWriteTime))" -ForegroundColor Green
            } else {
                Write-Host "  Cache DB: $cf (Not created yet)" -ForegroundColor DarkGray
            }
        }
        Write-Host ""
        Write-Host "  1. View Cache Status & Details"
        Write-Host "  2. Clear Scan Cache Databases"
        Write-Host "  3. Return to Main Menu"
        $cChoice = Read-Choice "Action" @("1", "2", "3") "1"
        if ($cChoice -eq "2") {
            $confirm = Read-YesNo "Are you sure you want to delete local scan cache files" $false
            if ($confirm) {
                foreach ($cf in $cacheFiles) {
                    if (Test-Path -LiteralPath $cf) {
                        Remove-Item -LiteralPath $cf -Force -ErrorAction SilentlyContinue
                        Write-Host "  Deleted: $cf" -ForegroundColor Yellow
                    }
                }
                Write-Host "Cache purged successfully." -ForegroundColor Green
            }
        } elseif ($cChoice -eq "1") {
            Write-Host "Scan cache provides sub-millisecond retrieval of cached HTTP requests and DNS responses." -ForegroundColor Cyan
            Write-Host "Use --time-budget to control scan duration while caching optimizes repeated scans." -ForegroundColor Cyan
        }
        Wait-UserReturn
        continue
    }

    $profile = switch ($mode) {
        "1" { "passive" }
        "2" { "quick" }
        "3" { "full" }
        "4" { "api" }
        "5" { "network" }
        "6" { "advanced" }
        "7" { "deep" }
        "18" { Read-Choice "Profile" @("quick", "full", "passive", "owasp", "bug-bounty", "api", "network", "advanced", "deep", "deepscan", "monitor") "quick" }
        "19" { "proxy" }
    }

    $target = Read-Host "Target domain, IP, CIDR, or URL"
    if ([string]::IsNullOrWhiteSpace($target)) {
        Write-Host "No target entered." -ForegroundColor Yellow
        Start-Sleep -Seconds 1
        continue
    }

    $defaultPortChoice = if ($profile -in @("deep", "deepscan", "full")) { "top1000" } else { "top100" }
    $ports = $defaultPortChoice
    if ($profile -ne "proxy") {
        $ports = Read-Choice "Ports" @("top100", "top1000", "all", "custom") $defaultPortChoice
        if ($ports -eq "custom") {
            $ports = Read-Host "Enter ports, for example 80,443,8080 or 1-1000"
            if ([string]::IsNullOrWhiteSpace($ports)) {
                $ports = $defaultPortChoice
            }
        }
    }

    $showJsonInWindow = Read-YesNo "Print JSON to console when complete" $false
    $openHtml = Read-YesNo "Open HTML report in browser after scan" $true
    $requestPdf = Read-YesNo "Generate publication-grade PDF report" $true
    $openPdf = if ($requestPdf) { Read-YesNo "Open PDF report after scan" $false } else { $false }
    $requestSarif = Read-YesNo "Generate OASIS SARIF v2.1.0 report (GitHub Code Scanning / CI/CD)" $false
    $debugLogging = Read-YesNo "Show debug log output in this window" $false
    $enterpriseSettings = Read-YesNo "Configure enterprise tuning (--time-budget, --depth, --log-format, --resume)" $false

    $scanArgs = @("--target", $target)
    
    if ($profile -eq "proxy") {
        $proxyPort = Read-Host "Enter local port for proxy [8080]"
        if ([string]::IsNullOrWhiteSpace($proxyPort)) {
            $proxyPort = "8080"
        }
        $scanArgs += "--proxy"
        $scanArgs += "127.0.0.1:$proxyPort"
    } else {
        $scanArgs += "--profile"
        $scanArgs += $profile
        $scanArgs += "--ports"
        $scanArgs += $ports
        
        # Options specific to advanced/deep profiles
        if ($profile -eq "deep" -or $profile -eq "deepscan") {
            $scanArgs += "--advanced"
            $scanArgs += "--show-all"
        } elseif ($profile -eq "advanced" -or $profile -eq "monitor") {
            $runAllAdvanced = Read-YesNo "Run all 40+ advanced modules (y) or select specific ones (n)" $true
            if ($runAllAdvanced) {
                $scanArgs += "--advanced"
            } else {
                $modules = Read-Host "Enter comma-separated modules (e.g. business_logic,idor,graphql,ai_app_security)"
                if (-not [string]::IsNullOrWhiteSpace($modules)) {
                    $scanArgs += "--modules"
                    $scanArgs += $modules
                }
            }
        }    

        if ($profile -in @("full", "api", "owasp", "bug-bounty", "advanced", "deep", "deepscan", "monitor")) {
            $provideAuth = Read-YesNo "Provide authentication for stateful/authenticated scanning" $false
            if ($provideAuth) {
                $authCookie = Read-Host "Enter Auth Cookie (e.g. session=abc123...)"
                if (-not [string]::IsNullOrWhiteSpace($authCookie)) {
                    $scanArgs += "--auth-cookie"
                    $scanArgs += $authCookie
                }
                $authToken = Read-Host "Enter Auth Bearer Token (e.g. eyJhbGci...)"
                if (-not [string]::IsNullOrWhiteSpace($authToken)) {
                    $scanArgs += "--auth-token"
                    $scanArgs += $authToken
                }
            }
            if ($profile -in @("advanced", "deep", "deepscan", "full")) {
                $hybridSource = Read-Host "Optional local source code path for hybrid SAST/secrets/deps check (Enter to skip)"
                if (-not [string]::IsNullOrWhiteSpace($hybridSource)) {
                    $scanArgs += @("--source-path", $hybridSource, "--check-slopsquatting")
                }
            }
        }

        if ($profile -in @("full", "api", "owasp", "bug-bounty", "advanced", "deep", "deepscan")) {
            $useProxy = Read-YesNo "Enable Smart Auto-Proxy / VPN Rerouting (Burp Suite, Clash, V2Ray, Tor)" $true
            if ($useProxy) {
                $customProxy = Read-Host "Enter custom upstream proxy URL if any (or press Enter for Auto-Detect)"
                if (-not [string]::IsNullOrWhiteSpace($customProxy)) {
                    $scanArgs += "--upstream-proxy"
                    $scanArgs += $customProxy
                } else {
                    $scanArgs += "--auto-proxy"
                }
            } else {
                $scanArgs += "--no-auto-proxy"
            }
        }
    }

    if ($enterpriseSettings) {
        $timeBudget = Read-Host "Enter max time budget in seconds (or press Enter for unlimited)"
        if (-not [string]::IsNullOrWhiteSpace($timeBudget)) {
            $scanArgs += "--time-budget"
            $scanArgs += $timeBudget
        }
        $crawlDepth = Read-Host "Enter crawl depth [1]"
        if (-not [string]::IsNullOrWhiteSpace($crawlDepth) -and $crawlDepth -ne "1") {
            $scanArgs += "--crawl-depth"
            $scanArgs += $crawlDepth
        }
        $logFmt = Read-Choice "Log output format" @("text", "json") "text"
        if ($logFmt -eq "json") {
            $scanArgs += "--log-format"
            $scanArgs += "json"
        }
        $resumeId = Read-Host "Enter scan ID to resume (or press Enter for new scan)"
        if (-not [string]::IsNullOrWhiteSpace($resumeId)) {
            $scanArgs += "--resume"
            $scanArgs += $resumeId
        }
    }

    if ($showJsonInWindow) {
        $scanArgs += "--json"
    }
    if ($requestSarif) {
        $scanArgs += "--sarif"
    }
    if ($requestPdf) {
        $scanArgs += "--pdf"
    }
    if ($debugLogging) {
        $scanArgs += "--debug"
    }

    Write-Host ""
    Write-Host "Starting PhantomScan..." -ForegroundColor Green
    if ($profile -eq "full") {
        Write-Host "[*] Full Scan Activated:" -ForegroundColor Cyan
        Write-Host "    - Deep Web Analysis (Headers, Cookies, CORS, Sensitive Paths)" -ForegroundColor Cyan
        Write-Host "    - Rust Native TLS Inspection (Certificates, SANs, Grading)" -ForegroundColor Cyan
        Write-Host "    - Go Concurrent TCP Port Scanner" -ForegroundColor Cyan
        Write-Host "    - Email Security (SPF/DMARC) & DNS Brute-forcing" -ForegroundColor Cyan
        Write-Host "    Note: Full scans may take 1-5 minutes depending on the target." -ForegroundColor Yellow
    } elseif ($profile -eq "advanced" -or $profile -eq "deep") {
        Write-Host "[*] Advanced Scan Activated:" -ForegroundColor Cyan
        Write-Host "    - Will execute advanced modules (Logic, IDOR, Injection, Chain Engine, etc.)" -ForegroundColor Cyan
        Write-Host "    - Deep testing may take additional time to complete." -ForegroundColor Yellow
    } elseif ($profile -ne "passive") {
        Write-Host "Real network scanning is enabled. Scans can take 1-3 minutes depending on target and ports." -ForegroundColor Yellow
    }
    Write-Host "& `"$Python`" `"$Cli`" $($scanArgs -join ' ')" -ForegroundColor DarkGray
    Write-Host ""

    $startedAt = Get-Date
    try {
        & $Python $Cli @scanArgs
        $exitCode = $LASTEXITCODE
    } catch {
        Write-Host "Scan failed: $($_.Exception.Message)" -ForegroundColor Red
        $exitCode = 1
    }

    if ($exitCode -eq 0 -and $openHtml) {
        $html = Get-NewestHtmlReport -StartedAt $startedAt
        if ($null -ne $html) {
            Write-Host "Opening HTML report: $($html.FullName)" -ForegroundColor Green
            Start-Process -FilePath $html.FullName
        } else {
            Write-Host "No new HTML report was found." -ForegroundColor Yellow
        }
    }

    $sarif = Get-NewestSarifReport -StartedAt $startedAt
    if ($null -ne $sarif) {
        Write-Host "SARIF report:   $($sarif.FullName)" -ForegroundColor Green
    }

    $pdf = Get-NewestPdfReport -StartedAt $startedAt
    if ($null -ne $pdf) {
        Write-Host "PDF report:     $($pdf.FullName)" -ForegroundColor Green
        if ($openPdf) {
            Write-Host "Opening PDF report: $($pdf.FullName)" -ForegroundColor Green
            Start-Process -FilePath $pdf.FullName
        }
    }

    Show-ScanLog -StartedAt $startedAt

    Write-Host ""
    Write-Host "Reports folder: $Reports" -ForegroundColor Cyan
    Write-Host "Logs folder:    $Logs" -ForegroundColor Cyan
    Wait-UserReturn "Scan completed! Press Enter to return to the main menu"
    continue
}

Write-Host ""
Write-Host "PhantomScan Launcher session ended. Goodbye!" -ForegroundColor DarkCyan
Write-Host ""
