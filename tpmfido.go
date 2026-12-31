package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/psanford/tpm-fido/config"
	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/fidohid"
	"github.com/psanford/tpm-fido/lidmon"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/nativemsg"
	"github.com/psanford/tpm-fido/tpm"
	"github.com/psanford/tpm-fido/tray"
	"github.com/psanford/tpm-fido/usbmon"
	"github.com/psanford/tpm-fido/userpresence"
	"github.com/psanford/tpm-fido/webauthn"
)

// Set by the release build. Reading it must not require a TPM or a desktop.
var version = "dev"

var (
	showVersion = flag.Bool("version", false, "Print the version and exit")
	backend     = flag.String("backend", "tpm", "Backend to use: tpm or memory")
	device      = flag.String("device", "/dev/tpmrm0", "TPM device path")
	mode        = flag.String("mode", "native", "Operating mode: native (Chrome extension) or daemon (virtual HID device)")
	showTray    = flag.Bool("tray", false, "Show system tray icon for toggling the virtual device (daemon mode only)")
	autoSwitch  = flag.Bool("auto-switch", true, "Automatically disable virtual key when a YubiKey is plugged in (tray mode only)")
	lidSwitch   = flag.Bool("lid-switch", true, "Automatically disable virtual key while the laptop lid is closed, since the fingerprint reader is unreachable (tray mode only)")
)

func main() {
	flag.Parse()
	if *showVersion {
		fmt.Println("tpm-fido", version)
		return
	}

	// Set up logging to stderr (Native Messaging uses stdout for communication)
	log.SetOutput(os.Stderr)
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	log.Printf("tpm-fido starting with backend=%s mode=%s", *backend, *mode)

	// Initialize the signer backend
	var signer ctap2.Signer
	var err error

	switch *backend {
	case "tpm":
		signer, err = tpm.New(*device)
		if err != nil {
			log.Fatalf("Failed to initialize TPM backend: %v", err)
		}
		log.Printf("TPM backend initialized using %s", *device)
	case "memory":
		signer, err = memory.New()
		if err != nil {
			log.Fatalf("Failed to initialize memory backend: %v", err)
		}
		log.Printf("Memory backend initialized (for testing only)")
	default:
		log.Fatalf("Unknown backend: %s (use 'tpm' or 'memory')", *backend)
	}

	// Resolve home directory (used for config and credential storage)
	homeDir, err := os.UserHomeDir()
	if err != nil {
		log.Fatalf("Failed to get home directory: %v", err)
	}

	// Load optional user configuration (e.g. which finger to use for
	// fingerprint verification). Missing/invalid config falls back to
	// default behavior.
	cfg := config.Load(homeDir)

	// Initialize user presence handler
	presence := userpresence.New(cfg.Finger)
	log.Printf("User presence handler initialized")

	// Initialize credential storage for resident keys
	storagePath := filepath.Join(homeDir, ".local", "share", "tpm-fido", "credentials.json")
	storage, err := ctap2.NewCredentialStorage(storagePath)
	if err != nil {
		log.Fatalf("Failed to create credential storage: %v", err)
	}
	log.Printf("Credential storage initialized at %s (%d credentials)", storagePath, storage.Count())

	// Create CTAP2 handler
	ctap2Handler := ctap2.NewHandler(signer, presence, storage)
	log.Printf("CTAP2 handler initialized")

	switch *mode {
	case "native":
		runNativeMode(ctap2Handler)
	case "daemon":
		runDaemonMode(ctap2Handler)
	default:
		log.Fatalf("Unknown mode: %s (use 'native' or 'daemon')", *mode)
	}
}

// runNativeMode runs as a Chrome Native Messaging host
func runNativeMode(ctap2Handler *ctap2.Handler) {
	ctap2Handler.IsPlatform = true

	handler := webauthn.NewHandler(ctap2Handler)
	log.Printf("WebAuthn handler initialized")

	ctx := context.Background()
	runNativeMessaging(ctx, handler)
}

// runDaemonMode creates a virtual FIDO2 HID device and handles CTAPHID traffic.
// If --tray is set, it also shows a system tray icon for toggling the device.
func runDaemonMode(ctap2Handler *ctap2.Handler) {
	ctap2Handler.IsPlatform = false

	if *showTray {
		runDaemonWithTray(ctap2Handler)
	} else {
		runDaemonHeadless(ctap2Handler)
	}
}

// runDaemonHeadless runs the virtual FIDO2 device without a tray icon.
func runDaemonHeadless(ctap2Handler *ctap2.Handler) {
	dev, err := fidohid.New("tpm-fido", ctap2Handler)
	if err != nil {
		log.Fatalf("Failed to create virtual FIDO2 device: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		sig := <-sigCh
		log.Printf("Received signal %v, shutting down", sig)
		cancel()
	}()

	log.Printf("Virtual FIDO2 HID device daemon started")

	if err := dev.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("Device error: %v", err)
	}

	dev.Close()
	log.Printf("Daemon stopped")
}

// Device selection is updated only on the tray event loop. Remember whether
// the device was stopped automatically so an event cannot undo a manual stop.
type switchState struct {
	autoSwitchOn, yubiKeyPresent, lidClosed bool
	stoppedByAuto                           bool
}

func (s *switchState) shouldRun(running bool) bool {
	if (s.autoSwitchOn && s.yubiKeyPresent) || s.lidClosed {
		s.stoppedByAuto = s.stoppedByAuto || running
		return false
	}
	start := s.stoppedByAuto
	s.stoppedByAuto = false
	return running || start
}

// runDaemonWithTray runs the virtual FIDO2 device with a system tray icon.
// The tray event loop runs on the main goroutine; the uhid device runs in
// a background goroutine and can be toggled on/off from the tray menu.
func runDaemonWithTray(ctap2Handler *ctap2.Handler) {
	var (
		mu        sync.Mutex
		devDone   chan struct{}
		devCancel context.CancelFunc
		state     = switchState{autoSwitchOn: *autoSwitch}
	)

	// startDevice creates and runs the virtual HID device in a goroutine.
	startDevice := func() {
		mu.Lock()
		defer mu.Unlock()

		if devCancel != nil {
			return // already running
		}

		d, err := fidohid.New("tpm-fido", ctap2Handler)
		if err != nil {
			log.Printf("Failed to create virtual FIDO2 device: %v", err)
			return
		}

		ctx, c := context.WithCancel(context.Background())
		devDone = make(chan struct{})
		devCancel = c

		go func() {
			defer close(devDone)
			log.Printf("Virtual FIDO2 HID device started")
			if err := d.Run(ctx); err != nil && err != context.Canceled {
				log.Printf("Device error: %v", err)
			}
			d.Close()
			log.Printf("Virtual FIDO2 HID device stopped")
		}()
	}

	// stopDevice destroys the virtual HID device.
	stopDevice := func() {
		mu.Lock()
		defer mu.Unlock()

		if devCancel != nil {
			devCancel()
			// Run owns the device. Let it finish opening and close exactly
			// once, even if a lid event arrives immediately on startup.
			<-devDone
			devCancel = nil
		}
	}

	// Handle SIGTERM/SIGINT for clean shutdown
	monCtx, monCancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		log.Printf("Received signal %v, shutting down", sig)
		monCancel()
		stopDevice()
		os.Exit(0)
	}()

	// Start the device immediately
	startDevice()

	// Create the tray with auto-switch callback.
	// Declare t first so closures can reference it.
	var t *tray.Tray

	// Monitor callbacks run on the tray event loop alongside manual toggles.
	// Decide and apply each transition before handling another event.
	reconcile := func(reason string) {
		mu.Lock()
		running := devCancel != nil
		mu.Unlock()
		if enabled := state.shouldRun(running); enabled != running {
			log.Printf("%s, setting virtual device active=%v", reason, enabled)
			if enabled {
				startDevice()
			} else {
				stopDevice()
			}
			t.SetActive(enabled)
		}
	}

	t = tray.New(
		func() { // onEnable
			state.stoppedByAuto = false
			startDevice()
		},
		func() { // onDisable
			state.stoppedByAuto = false
			stopDevice()
		},
		func() { // onQuit
			monCancel()
			stopDevice()
		},
		func(enabled bool) { // onAutoSwitchChanged
			state.autoSwitchOn = enabled
			reconcile(fmt.Sprintf("auto-switch set to %v", enabled))
		},
	)
	t.SetAutoSwitch(state.autoSwitchOn)

	// Start the USB monitor for YubiKey detection
	mon := &usbmon.Monitor{
		VendorID: "1050", // Yubico
		Interval: 2 * time.Second,
		OnInsert: func(product string) {
			t.Dispatch(monCtx, func() {
				state.yubiKeyPresent = true
				t.SetYubiKeyDetected(true, product)
				reconcile("YubiKey inserted")
			})
		},
		OnRemove: func() {
			t.Dispatch(monCtx, func() {
				state.yubiKeyPresent = false
				t.SetYubiKeyDetected(false, "")
				reconcile("YubiKey removed")
			})
		},
	}

	go mon.Run(monCtx)

	// Disable the virtual device while the lid is closed: the fingerprint
	// reader can't be touched, so a request would just hang the browser
	// until it times out instead of letting the site fall back to a password.
	if *lidSwitch {
		lid := &lidmon.Monitor{
			Interval: 2 * time.Second,
			OnChange: func(closed bool) {
				t.Dispatch(monCtx, func() {
					state.lidClosed = closed
					reconcile(fmt.Sprintf("lid closed=%v", closed))
				})
			},
		}
		go lid.Run(monCtx)
	}

	log.Printf("Starting system tray icon (auto-switch=%v)", state.autoSwitchOn)
	t.Run()
	log.Printf("Daemon stopped")
}

// runNativeMessaging runs the Native Messaging I/O loop
func runNativeMessaging(ctx context.Context, handler *webauthn.Handler) {
	log.Printf("Starting Native Messaging loop")

	for {
		// Read request from stdin
		msg, err := nativemsg.Read(os.Stdin)
		if err != nil {
			if err == io.EOF {
				log.Printf("Extension closed connection (EOF)")
				return
			}
			log.Printf("Read error: %v", err)
			return
		}

		log.Printf("Received message: %d bytes", len(msg))

		// Handle the request
		response := handler.HandleRequest(ctx, msg)

		// Write response to stdout
		if err := nativemsg.Write(os.Stdout, response); err != nil {
			log.Printf("Write error: %v", err)
			return
		}

		log.Printf("Response sent")
	}
}
