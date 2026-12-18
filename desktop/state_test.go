package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestNormalizeHubUrl(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "http://127.0.0.1:19091/"},
		{"   ", "http://127.0.0.1:19091/"},
		{"http://127.0.0.1:19091", "http://127.0.0.1:19091/"},
		{"http://127.0.0.1:19091/", "http://127.0.0.1:19091/"},
		{"http://127.0.0.1:29091", "http://127.0.0.1:29091/"},
	}
	for _, tc := range cases {
		if got := normalizeHubUrl(tc.in); got != tc.want {
			t.Errorf("normalizeHubUrl(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDeriveKernelEndpoint(t *testing.T) {
	cases := []struct {
		name      string
		hubUrl    string
		wantSB    bool
		wantBase  string
		wantVer   string
		wantZash  string
		wantProxy string
	}{
		{
			name:      "default_empty",
			hubUrl:    "",
			wantSB:    false,
			wantBase:  "http://127.0.0.1:19090",
			wantVer:   "http://127.0.0.1:19090/version",
			wantZash:  "http://127.0.0.1:19090/ui/",
			wantProxy: "127.0.0.1:17890",
		},
		{
			name:      "prod_19091",
			hubUrl:    "http://127.0.0.1:19091/",
			wantSB:    false,
			wantBase:  "http://127.0.0.1:19090",
			wantVer:   "http://127.0.0.1:19090/version",
			wantZash:  "http://127.0.0.1:19090/ui/",
			wantProxy: "127.0.0.1:17890",
		},
		{
			name:      "sandbox_29091",
			hubUrl:    "http://127.0.0.1:29091/",
			wantSB:    true,
			wantBase:  "http://127.0.0.1:29090",
			wantVer:   "http://127.0.0.1:29090/version",
			wantZash:  "http://127.0.0.1:29090/ui/",
			wantProxy: "127.0.0.1:27890",
		},
		{
			name:      "sandbox_29091_no_slash",
			hubUrl:    "http://localhost:29091",
			wantSB:    true,
			wantBase:  "http://127.0.0.1:29090",
			wantVer:   "http://127.0.0.1:29090/version",
			wantZash:  "http://127.0.0.1:29090/ui/",
			wantProxy: "127.0.0.1:27890",
		},
		{
			name:      "custom_non_sandbox_port",
			hubUrl:    "http://127.0.0.1:39091/",
			wantSB:    false,
			wantBase:  "http://127.0.0.1:19090",
			wantVer:   "http://127.0.0.1:19090/version",
			wantZash:  "http://127.0.0.1:19090/ui/",
			wantProxy: "127.0.0.1:17890",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := deriveKernelEndpoint(tc.hubUrl)
			wantPort := 19090
			if tc.wantSB {
				wantPort = 29090
			}
			if got.Sandbox != tc.wantSB || got.ControlPort != wantPort || got.KernelBaseURL != tc.wantBase || got.VersionURL != tc.wantVer || got.ZashboardURL != tc.wantZash || got.MixedProxyHostPort != tc.wantProxy {
				t.Fatalf("deriveKernelEndpoint(%q) = %+v, want sandbox=%v port=%d base=%s ver=%s zash=%s proxy=%s",
					tc.hubUrl, got, tc.wantSB, wantPort, tc.wantBase, tc.wantVer, tc.wantZash, tc.wantProxy)
			}
		})
	}
}

func TestEvaluateTrayVisual(t *testing.T) {
	cases := []struct {
		name      string
		snap      TraySnapshot
		wantState TrayHealthState
		wantColor string
		wantTip   string
	}{
		{
			name: "healthy_tun_green",
			snap: TraySnapshot{
				HubReachable:    true,
				KernelReachable: true,
				TakeoverMode:    "tun",
				ProfileMode:     "company_direct",
			},
			wantState: TrayStateHealthy,
			wantColor: "green",
			wantTip:   "HiNetManager (tun | company_direct)",
		},
		{
			name: "healthy_sysproxy_blue",
			snap: TraySnapshot{
				HubReachable:    true,
				KernelReachable: true,
				TakeoverMode:    "system_proxy",
				ProfileMode:     "cn_anti_gfw",
			},
			wantState: TrayStateHealthy,
			wantColor: "blue",
			wantTip:   "HiNetManager (system_proxy | cn_anti_gfw)",
		},
		{
			name: "healthy_port_only_amber",
			snap: TraySnapshot{
				HubReachable:    true,
				KernelReachable: true,
				TakeoverMode:    "port_only",
				ProfileMode:     "company_direct",
			},
			wantState: TrayStateHealthy,
			wantColor: "amber",
			wantTip:   "HiNetManager (port_only | company_direct)",
		},
		{
			name: "healthy_sandbox_amber",
			snap: TraySnapshot{
				HubReachable:    true,
				KernelReachable: true,
				Sandbox:         true,
				TakeoverMode:    "tun",
				ProfileMode:     "company_direct",
			},
			wantState: TrayStateHealthy,
			wantColor: "amber",
			wantTip:   "HiNetManager 沙箱 (company_direct)",
		},
		{
			name: "healthy_empty_modes_fallback",
			snap: TraySnapshot{
				HubReachable:    true,
				KernelReachable: true,
			},
			wantState: TrayStateHealthy,
			wantColor: "green",
			wantTip:   "HiNetManager (tun | company_direct)",
		},
		{
			name: "kernel_ok_hub_offline_amber",
			snap: TraySnapshot{
				HubReachable:    false,
				KernelReachable: true,
				TakeoverMode:    "tun",
				ProfileMode:     "company_direct",
			},
			wantState: TrayStateHubOffline,
			wantColor: "amber",
			wantTip:   "HiNetManager (核心正常 | 管理界面离线)",
		},
		{
			name: "both_offline_red",
			snap: TraySnapshot{
				HubReachable:    false,
				KernelReachable: false,
			},
			wantState: TrayStateKernelOffline,
			wantColor: "offline",
			wantTip:   "HiNetManager (核心离线 - 可右键应急恢复)",
		},
		{
			name: "hub_online_but_kernel_offline_red",
			snap: TraySnapshot{
				HubReachable:    true,
				KernelReachable: false,
				TakeoverMode:    "tun",
				ProfileMode:     "company_direct",
			},
			wantState: TrayStateKernelOffline,
			wantColor: "offline",
			wantTip:   "HiNetManager (核心离线 - 可右键应急恢复)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateTrayVisual(tc.snap)
			if got.State != tc.wantState || got.ColorKey != tc.wantColor || got.Tooltip != tc.wantTip {
				t.Fatalf("evaluateTrayVisual(%+v) = %+v, want state=%s color=%s tip=%q",
					tc.snap, got, tc.wantState, tc.wantColor, tc.wantTip)
			}
		})
	}
}

func TestProbeKernelVersion(t *testing.T) {
	t.Run("200_ok", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/version" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"meta":true,"version":"v1.19"}`))
		}))
		defer srv.Close()

		if !probeKernelVersion(srv.URL+"/version", 500*time.Millisecond) {
			t.Fatalf("expected kernel version probe to succeed")
		}
	})

	t.Run("500_fail", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		if probeKernelVersion(srv.URL+"/version", 500*time.Millisecond) {
			t.Fatalf("expected 500 response to return false")
		}
	})

	t.Run("timeout_fail", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(250 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		if probeKernelVersion(srv.URL+"/version", 50*time.Millisecond) {
			t.Fatalf("expected slow response to time out and return false")
		}
	})

	t.Run("empty_url_fail", func(t *testing.T) {
		if probeKernelVersion("", 100*time.Millisecond) {
			t.Fatalf("expected empty URL to return false")
		}
	})
}

func TestResolveRescuePathsAndArgs(t *testing.T) {
	t.Run("prod_portable_zero_env", func(t *testing.T) {
		p := resolveRescuePaths(`E:\Portable\HiNetManager\bin\HiNetDesktop.exe`, "http://127.0.0.1:19091/", func(string) string { return "" })
		if p.Sandbox {
			t.Fatalf("expected prod mode")
		}
		if p.AppHome != `E:\Portable\HiNetManager` {
			t.Errorf("AppHome = %q", p.AppHome)
		}
		if p.KernelExe != `E:\Portable\HiNetManager\bin\HiNetManager.exe` {
			t.Errorf("KernelExe = %q", p.KernelExe)
		}
		if p.SysProxyExe != `E:\Portable\HiNetManager\bin\sysproxy.exe` {
			t.Errorf("SysProxyExe = %q", p.SysProxyExe)
		}
		if p.CtlScript != `E:\Portable\HiNetManager\hinet\hinet-ctl.mjs` {
			t.Errorf("CtlScript = %q", p.CtlScript)
		}
		if p.DataDir != `E:\Portable\HiNetManager\data` {
			t.Errorf("DataDir = %q", p.DataDir)
		}
		if p.WorkDir != `E:\Portable\HiNetManager\data` {
			t.Errorf("WorkDir = %q", p.WorkDir)
		}
		if p.RuntimeDir != `E:\Portable\HiNetManager\data\runtime` {
			t.Errorf("RuntimeDir = %q", p.RuntimeDir)
		}
		if p.LastKnownGoodConfig != `E:\Portable\HiNetManager\data\last-known-good\runtime-config.yaml` {
			t.Errorf("LastKnownGoodConfig = %q", p.LastKnownGoodConfig)
		}
		if p.UserDataDir != `E:\Portable\HiNetManager\data\desktop-webview` {
			t.Errorf("UserDataDir = %q", p.UserDataDir)
		}
		wantArgs := []string{"-d", `E:\Portable\HiNetManager\data`, "-f", `E:\Portable\HiNetManager\data\last-known-good\runtime-config.yaml`}
		if gotArgs := buildKernelLaunchArgs(p); !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Errorf("buildKernelLaunchArgs = %v, want %v", gotArgs, wantArgs)
		}
		safe := buildRescueSafePaths(p)
		for _, mustHave := range []string{
			`E:\Portable\HiNetManager\data`,
			`E:\Portable\HiNetManager\data\last-known-good`,
			`E:\Portable\HiNetManager\data\ui`,
			`E:\Portable\HiNetManager\data\rules`,
			`E:\Portable\HiNetManager\data\providers`,
			`E:\Portable\HiNetManager\data\runtime`,
		} {
			if !strings.Contains(safe, mustHave) {
				t.Errorf("SAFE_PATHS %q missing %q", safe, mustHave)
			}
		}
	})

	t.Run("prod_custom_hinet_data_dir_override", func(t *testing.T) {
		env := map[string]string{
			"HINET_DATA_DIR": `F:\custom-data`,
			"DEV_CACHE":      `C:\ignored\cache`,
		}
		p := resolveRescuePaths(`D:\Apps\HiNetManager\bin\HiNetDesktop.exe`, "http://127.0.0.1:19091/", func(k string) string { return env[k] })
		if p.LastKnownGoodConfig != `F:\custom-data\last-known-good\runtime-config.yaml` {
			t.Errorf("LastKnownGoodConfig = %q", p.LastKnownGoodConfig)
		}
		if p.WorkDir != `F:\custom-data` {
			t.Errorf("WorkDir = %q", p.WorkDir)
		}
	})

	t.Run("sandbox_mode_stays_inside_portable_data", func(t *testing.T) {
		p := resolveRescuePaths(`D:\Apps\HiNetManager\bin\HiNetDesktop.exe`, "http://127.0.0.1:29091/", func(string) string { return "" })
		if !p.Sandbox {
			t.Fatalf("expected sandbox mode")
		}
		if p.WorkDir != `D:\Apps\HiNetManager\data\dev-sandbox` {
			t.Errorf("WorkDir = %q", p.WorkDir)
		}
		if p.LastKnownGoodConfig != `D:\Apps\HiNetManager\data\dev-sandbox\last-known-good\runtime-config.yaml` {
			t.Errorf("LastKnownGoodConfig = %q", p.LastKnownGoodConfig)
		}
		if p.UserDataDir != `D:\Apps\HiNetManager\data\dev-sandbox\desktop-webview` {
			t.Errorf("UserDataDir = %q", p.UserDataDir)
		}
		safe := buildRescueSafePaths(p)
		if !strings.Contains(safe, `D:\Apps\HiNetManager\data\dev-sandbox\providers`) {
			t.Errorf("sandbox SAFE_PATHS missing sandbox providers: %q", safe)
		}
	})

	t.Run("hub_restart_args_prod_and_sandbox", func(t *testing.T) {
		gotProd := buildHubRestartArgs(`D:\Apps\HiNetManager\hinet\hinet-ctl.mjs`, false)
		wantProd := []string{`D:\Apps\HiNetManager\hinet\hinet-ctl.mjs`, "hub-restart"}
		if !reflect.DeepEqual(gotProd, wantProd) {
			t.Errorf("buildHubRestartArgs(prod) = %v, want %v", gotProd, wantProd)
		}
		gotSB := buildHubRestartArgs(`D:\Apps\HiNetManager\hinet\hinet-ctl.mjs`, true)
		wantSB := []string{`D:\Apps\HiNetManager\hinet\hinet-ctl.mjs`, "hub-restart", "--sandbox"}
		if !reflect.DeepEqual(gotSB, wantSB) {
			t.Errorf("buildHubRestartArgs(sandbox) = %v, want %v", gotSB, wantSB)
		}
	})

	t.Run("select_node_prefers_bundled_bin_node", func(t *testing.T) {
		bundled := `E:\Portable\HiNetManager\bin\node.exe`
		got := selectNodeExePath(
			bundled,
			func(p string) bool { return p == bundled || p == `C:\Program Files\nodejs\node.exe` },
			func(string) (string, error) { return `C:\Program Files\nodejs\node.exe`, nil },
			[]string{`C:\Program Files\nodejs\node.exe`},
		)
		if got != bundled {
			t.Fatalf("selectNodeExePath preferred %q, want bundled %q", got, bundled)
		}
		gotFallback := selectNodeExePath(
			bundled,
			func(p string) bool { return p == `C:\Program Files\nodejs\node.exe` },
			func(string) (string, error) { return "", nil },
			[]string{`C:\Program Files\nodejs\node.exe`},
		)
		if gotFallback != `C:\Program Files\nodejs\node.exe` {
			t.Fatalf("selectNodeExePath fallback = %q", gotFallback)
		}
	})
}

func TestSandboxKillIsolation(t *testing.T) {
	t.Run("sandbox_only_kills_exact_pid", func(t *testing.T) {
		args, ok := buildTaskkillArgs(true, 12345)
		if !ok || !reflect.DeepEqual(args, []string{"/PID", "12345", "/F"}) {
			t.Fatalf("buildTaskkillArgs(sandbox, 12345) = (%v, %v)", args, ok)
		}
	})

	t.Run("sandbox_never_falls_back_to_im_kill", func(t *testing.T) {
		for _, badPid := range []int{0, -1, -99} {
			args, ok := buildTaskkillArgs(true, badPid)
			if ok || len(args) != 0 {
				t.Fatalf("sandbox must NOT produce taskkill args for invalid pid %d: (%v, %v)", badPid, args, ok)
			}
		}
	})

	t.Run("prod_kills_by_image_name", func(t *testing.T) {
		args, ok := buildTaskkillArgs(false, 0)
		if !ok || !reflect.DeepEqual(args, []string{"/IM", "HiNetManager.exe", "/F"}) {
			t.Fatalf("buildTaskkillArgs(prod, 0) = (%v, %v)", args, ok)
		}
	})

	t.Run("parse_single_positive_pid", func(t *testing.T) {
		if got := parseSinglePositivePid("  4218 \r\n"); got != 4218 {
			t.Errorf("got %d, want 4218", got)
		}
		if got := parseSinglePositivePid(""); got != 0 {
			t.Errorf("got %d, want 0", got)
		}
		if got := parseSinglePositivePid("not-a-pid\n-5\n0"); got != 0 {
			t.Errorf("got %d, want 0", got)
		}
	})

	t.Run("sandbox_pid_ps_command_targets_port_and_process_name", func(t *testing.T) {
		cmd := buildSandboxKernelPidPSCommand(29090)
		if !strings.Contains(cmd, "-LocalPort 29090") || !strings.Contains(cmd, "HiNetManager") {
			t.Errorf("unexpected sandbox pid query cmd: %s", cmd)
		}
		vcmd := buildVerifyKernelPidPSCommand(4218)
		if !strings.Contains(vcmd, "-Id 4218") || !strings.Contains(vcmd, "HiNetManager") {
			t.Errorf("unexpected verify pid cmd: %s", vcmd)
		}
	})
}

func TestConfigNeedsElevation(t *testing.T) {
	tunEnabled := `
mixed-port: 17890
dns:
  enable: true
tun:
  enable: true
  stack: system
`
	tunDisabled := `
mixed-port: 17890
dns:
  enable: true
tun:
  # enable: true
  enable: false
`
	onlyDnsEnabled := `
dns:
  enable: true
sniffer:
  enable: true
`
	if !configNeedsElevation(tunEnabled, false) {
		t.Errorf("expected tun.enable=true in prod to require elevation")
	}
	if configNeedsElevation(tunEnabled, true) {
		t.Errorf("expected sandbox mode never to require elevation")
	}
	if configNeedsElevation(tunDisabled, false) {
		t.Errorf("expected tun.enable=false not to require elevation")
	}
	if configNeedsElevation(onlyDnsEnabled, false) {
		t.Errorf("expected dns.enable=true without tun section not to require elevation")
	}
}

func TestBuildElevatedKernelPSCommandAndEncoding(t *testing.T) {
	cmd := buildElevatedKernelPSCommand(
		`D:\Apps\O'Brien\HiNetManager.exe`,
		[]string{"-d", `C:\dev\cache\HiNetManager`, "-f", `C:\dev\cache\HiNetManager\last-known-good\runtime-config.yaml`},
		`C:\dev\cache\HiNetManager;C:\dev\cache\HiNetManager\last-known-good`,
	)
	if !strings.Contains(cmd, `$env:SAFE_PATHS='C:\dev\cache\HiNetManager;C:\dev\cache\HiNetManager\last-known-good'`) {
		t.Errorf("SAFE_PATHS missing or malformed: %s", cmd)
	}
	if !strings.Contains(cmd, `D:\Apps\O''Brien\HiNetManager.exe`) {
		t.Errorf("single quote escaping failed: %s", cmd)
	}
	if !strings.Contains(cmd, `-WindowStyle Hidden`) {
		t.Errorf("expected Hidden window style: %s", cmd)
	}

	encoded := encodePSCommandUTF16LE(cmd)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("UTF-16LE byte length must be even, got %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[i*2]) | (uint16(raw[i*2+1]) << 8)
	}
	decoded := string(utf16.Decode(u16))
	if decoded != cmd {
		t.Fatalf("UTF-16LE roundtrip mismatch:\ngot:  %s\nwant: %s", decoded, cmd)
	}
}

func TestSysProxyParsingAndGuard(t *testing.T) {
	t.Run("sysproxy_show_matching_target", func(t *testing.T) {
		st := parseSysProxyShowOutput("127.0.0.1:17890\r\n", 0)
		if !st.Supported || !st.Enabled || st.Server != "127.0.0.1:17890" {
			t.Fatalf("unexpected parseSysProxyShowOutput: %+v", st)
		}
		ok, _ := shouldDisableSysProxy(st, "127.0.0.1:17890")
		if !ok {
			t.Fatalf("expected shouldDisableSysProxy=true for matching 127.0.0.1:17890")
		}
	})

	t.Run("sysproxy_show_disabled_empty", func(t *testing.T) {
		st := parseSysProxyShowOutput("", 0)
		if !st.Supported || st.Enabled {
			t.Fatalf("unexpected status: %+v", st)
		}
		ok, _ := shouldDisableSysProxy(st, "127.0.0.1:17890")
		if ok {
			t.Fatalf("expected shouldDisableSysProxy=false when proxy disabled")
		}
	})

	t.Run("sysproxy_show_external_proxy_preserved", func(t *testing.T) {
		for _, srv := range []string{
			"127.0.0.1:7890",
			"10.18.1.2:8080",
			"127.0.0.1:178901",
			"http=127.0.0.1:7890;https=127.0.0.1:7890",
		} {
			st := parseSysProxyShowOutput(srv, 0)
			ok, note := shouldDisableSysProxy(st, "127.0.0.1:17890")
			if ok {
				t.Errorf("must NOT disable external proxy %q (note=%s)", srv, note)
			}
		}
	})

	t.Run("sysproxy_show_multi_scheme_matching", func(t *testing.T) {
		st := parseSysProxyShowOutput("http=127.0.0.1:17890;https=127.0.0.1:17890", 0)
		ok, _ := shouldDisableSysProxy(st, "127.0.0.1:17890")
		if !ok {
			t.Fatalf("expected multi-scheme matching 127.0.0.1:17890 to disable")
		}
	})

	t.Run("sysproxy_query_usage_unsupported", func(t *testing.T) {
		st := parseSysProxyQueryOutput("Usage: sysproxy.exe [show | on | off | wait-and-cleanup <proxy host> <proxy port>]", 1)
		if st.Supported {
			t.Fatalf("expected Usage output to mark Supported=false")
		}
		ok, _ := shouldDisableSysProxy(st, "127.0.0.1:17890")
		if ok {
			t.Fatalf("unsupported status must never disable proxy")
		}
	})

	t.Run("sysproxy_query_flags_bitmask", func(t *testing.T) {
		// flags=3 (DIRECT|PROXY) + 127.0.0.1:17890 -> should disable
		stOn := parseSysProxyQueryOutput("3\r\n127.0.0.1:17890\r\nlocalhost;<local>\r\n", 0)
		if !stOn.Supported || !stOn.Enabled || stOn.Server != "127.0.0.1:17890" {
			t.Fatalf("unexpected stOn: %+v", stOn)
		}
		if ok, _ := shouldDisableSysProxy(stOn, "127.0.0.1:17890"); !ok {
			t.Fatalf("expected flags=3 matching target to disable")
		}

		// flags=1 (only DIRECT, proxy OFF, stale server left in registry) -> must NOT disable
		stOff := parseSysProxyQueryOutput("1\r\n127.0.0.1:17890\r\nlocalhost;<local>\r\n", 0)
		if !stOff.Supported || stOff.Enabled {
			t.Fatalf("expected flags=1 to be disabled, got %+v", stOff)
		}
		if ok, _ := shouldDisableSysProxy(stOff, "127.0.0.1:17890"); ok {
			t.Fatalf("must NOT disable when flags=1 (proxy off)")
		}

		// flags=3 + external proxy -> must NOT disable
		stExt := parseSysProxyQueryOutput("3\r\n10.1.2.3:8080\r\n<local>\r\n", 0)
		if ok, _ := shouldDisableSysProxy(stExt, "127.0.0.1:17890"); ok {
			t.Fatalf("must NOT disable external proxy in query bitmask format")
		}
	})

	t.Run("reg_query_fallback", func(t *testing.T) {
		regOn := `
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    127.0.0.1:17890
    ProxyOverride  REG_SZ    localhost;<local>
`
		st := parseRegProxyQueryOutput(regOn, 0)
		if !st.Supported || !st.Enabled || st.Server != "127.0.0.1:17890" {
			t.Fatalf("unexpected reg parse: %+v", st)
		}
		if ok, _ := shouldDisableSysProxy(st, "127.0.0.1:17890"); !ok {
			t.Fatalf("expected reg ProxyEnable=0x1 + 127.0.0.1:17890 to disable")
		}
		if ok, _ := shouldDisableSysProxy(st, "127.0.0.1:27890"); ok {
			t.Fatalf("sandbox guard must NOT disable prod proxy 17890")
		}

		regOff := `
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x0
    ProxyServer    REG_SZ    127.0.0.1:17890
`
		stOff := parseRegProxyQueryOutput(regOff, 0)
		if ok, _ := shouldDisableSysProxy(stOff, "127.0.0.1:17890"); ok {
			t.Fatalf("must NOT disable when ProxyEnable is 0x0")
		}

		regExt := `
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    127.0.0.1:10808
`
		stExt := parseRegProxyQueryOutput(regExt, 0)
		if ok, _ := shouldDisableSysProxy(stExt, "127.0.0.1:17890"); ok {
			t.Fatalf("must NOT disable third-party proxy 127.0.0.1:10808")
		}
	})

	t.Run("build_sysproxy_off_args", func(t *testing.T) {
		got := buildSysProxyOffArgs("127.0.0.1:17890")
		want := [][]string{
			{"off", "127.0.0.1", "17890"},
			{"off"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("buildSysProxyOffArgs = %v, want %v", got, want)
		}
		gotSB := buildSysProxyOffArgs("127.0.0.1:27890")
		if !reflect.DeepEqual(gotSB[0], []string{"off", "127.0.0.1", "27890"}) {
			t.Fatalf("sandbox off args = %v", gotSB)
		}
	})
}
