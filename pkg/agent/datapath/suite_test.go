/*
Copyright 2021 The Everoute Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package datapath

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/everoute/everoute/pkg/metrics"
)

var (
	ovsEnvOnce   sync.Once
	ovsEnvReason string
)

// ovsTestEnvUnavailable returns a reason if this package's OVS-backed tests
// cannot run, or an empty string otherwise.
func ovsTestEnvUnavailable() string {
	ovsEnvOnce.Do(func() {
		ovsEnvReason = probeOVSTestEnv()
	})
	return ovsEnvReason
}

func probeOVSTestEnv() string {
	if os.Geteuid() != 0 {
		return "root privileges are required to program the OVS datapath"
	}
	for _, bin := range []string{"ovs-vsctl", "ovs-ofctl"} {
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Sprintf("%s is not available: %v", bin, err)
		}
	}
	// The tests invoke these exact paths, so a different installation layout
	// has to be treated as unavailable rather than failing in the middle of a
	// test.
	for _, path := range []string{"/usr/bin/ovs-ofctl", ovsctlScriptPath, "/var/run/openvswitch/db.sock"} {
		if _, err := os.Stat(path); err != nil {
			return fmt.Sprintf("%s is not accessible: %v", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "ovs-vsctl", "list-br").Run(); err != nil {
		return fmt.Sprintf("ovs-vsctl cannot reach the OVS database: %v", err)
	}
	return ""
}

// requireOVS skips the calling test when the OVS environment is unavailable.
// Tests that construct their own OVS bridges must call it as well, so that a
// missing environment does not turn into a hang or a fatal error.
func requireOVS(t *testing.T) {
	t.Helper()
	if reason := ovsTestEnvUnavailable(); reason != "" {
		t.Skipf("skip OVS integration test: %s", reason)
	}
}

func TestMain(m *testing.M) {
	reason := ovsTestEnvUnavailable()
	if reason == "" {
		setupEverouteDp()
		setupOverlayDp()
	} else {
		log.Infof("Skip OVS test fixtures: %s", reason)
	}

	exitCode := m.Run()

	if reason == "" {
		teardownEverouteDp()
		teardownOverlayDp()
	}
	os.Exit(exitCode)
}

func setupEverouteDp() {
	if err := ExcuteCommand(SetupBridgeChain, "ovsbr0"); err != nil {
		log.Fatalf("Failed to setup bridgechain, error: %v", err)
	}

	ctrl.SetLogger(klog.Background())
	datapathManager = NewDatapathManager(&datapathConfig, endpointIPChan, metrics.NewAgentMetric())
	datapathManager.InitializeDatapath(ctx)
}

func setupOverlayDp() {
	if err := ExcuteCommand(SetupBridgeChain, cniBrName); err != nil {
		log.Fatalf("Failed to setup bridgechain, error: %v", err)
	}
	if err := ExcuteCommand(SetupCNIBridgeChain, cniBrName); err != nil {
		log.Fatalf("Failed to setup cni bridgechain, error: %v", err)
	}
	if err := ExcuteCommand(SetupTunnelBridgeChain, cniBrName); err != nil {
		log.Fatalf("Failed to setup tunnel bridgechain, error: %v", err)
	}

	var err error
	cniDpMgr, err = InitCNIDpMgrUT(ctx, cniBrName, false, true, false)
	if err != nil || cniDpMgr == nil {
		log.Fatalf("Failed to init cni dp mgr, err: %v", err)
	}
}

func teardownEverouteDp() {
	_ = ExcuteCommand(CleanBridgeChain, "ovsbr0")
}

func teardownOverlayDp() {
	_ = ExcuteCommand(CleanBridgeChain, cniBrName)
}
