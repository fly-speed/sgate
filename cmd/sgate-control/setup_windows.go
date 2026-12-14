package main

import "unsafe"

const (
	idCopySetupToken = 114
	idResetAdmin     = 115
	setupTimer       = 2
	windowWidth      = 692
	windowHeight     = 396
	setupHeight      = 104
)

var (
	setupControls []uintptr
	setupField    uintptr
	shownToken    string
)

func buildSetupPanel() {
	const readOnlyEdit = 0x10000 | 0x00800000 | 0x0800 | 0x0080 // WS_TABSTOP | WS_BORDER | ES_READONLY | ES_AUTOHSCROLL
	setupField = control("EDIT", "", readOnlyEdit, 44, 405, 464, 30, 0)
	sendMessage.Call(setupField, 0x30, setupFont, 1) // WM_SETFONT
	setupControls = []uintptr{
		label("管理员初始化令牌 · 复制后打开管理页面创建账号", 44, 366, 590, 26, sectionFont, colorText, cardBrush, 0),
		setupField,
		button("复制令牌", 520, 401, 114, idCopySetupToken),
	}
}

func refreshSetupToken() {
	var token string
	if !closing && !choosingExit && !inTray && resetPending == nil {
		token = controller.InitialSetupToken()
	}
	if token == shownToken {
		return
	}

	wasVisible := shownToken != ""
	shownToken = token
	setText.Call(setupField, uintptr(unsafe.Pointer(wide(token))))
	if visible := token != ""; visible != wasVisible {
		showControls(setupControls, visible)
		height := windowHeight
		if visible {
			height += setupHeight
		}
		resizeSetupWindow(height)
		user32.NewProc("InvalidateRect").Call(mainWindow, 0, 1)
	}
}

func resizeSetupWindow(height int) {
	const noMove, noZOrder, noActivate = 0x0002, 0x0004, 0x0010
	var x, y int32
	flags := uintptr(noMove | noZOrder | noActivate)
	if height > windowHeight {
		var bounds rectangle
		var monitor struct {
			size          uint32
			display, work rectangle
			flags         uint32
		} // MONITORINFO
		monitor.size = uint32(unsafe.Sizeof(monitor))
		handle, _, _ := user32.NewProc("MonitorFromWindow").Call(mainWindow, 2) // MONITOR_DEFAULTTONEAREST
		windowOK, _, _ := user32.NewProc("GetWindowRect").Call(mainWindow, uintptr(unsafe.Pointer(&bounds)))
		monitorOK, _, _ := user32.NewProc("GetMonitorInfoW").Call(handle, uintptr(unsafe.Pointer(&monitor)))
		if windowOK != 0 && monitorOK != 0 && bounds.top+int32(px(height)) > monitor.work.bottom {
			x, y = bounds.left, max(monitor.work.top, monitor.work.bottom-int32(px(height)))
			flags &^= noMove
		}
	}
	user32.NewProc("SetWindowPos").Call(mainWindow, 0, uintptr(x), uintptr(y), px(windowWidth), px(height), flags)
}

func copySetupToken() {
	refreshSetupToken()
	if shownToken != "" {
		sendMessage.Call(setupField, 0x00b1, 0, ^uintptr(0)) // EM_SETSEL, select all
		sendMessage.Call(setupField, 0x0301, 0, 0)           // WM_COPY
	}
}

type resetResult struct {
	backup string
	err    error
}

var managementButton, editButton, resetButton uintptr
var resetPending chan resetResult

func confirmAdminReset() error {
	target, err := controller.AdminResetTarget()
	if err != nil {
		return err
	}
	message := "确定重置本机 Web 管理员密码吗？\r\n\r\n将停止并重新启动客户端，代理和 VPN 连接会中断。原管理员账号会备份在同一目录，旧登录会话将失效。\r\n\r\n账号文件：" + target.UsersFile + "\r\n\r\n重启后请使用新令牌重新创建管理员。VPN 账号和代理密码保持不变。"
	const yesNoWarningDefaultNo = 0x04 | 0x30 | 0x100
	result, _, _ := user32.NewProc("MessageBoxW").Call(mainWindow, uintptr(unsafe.Pointer(wide(message))), address("重置管理员密码"), yesNoWarningDefaultNo)
	if result != 6 {
		return nil
	}
	done := make(chan resetResult, 1)
	resetPending = done
	enableWindow.Call(managementButton, 0)
	enableWindow.Call(editButton, 0)
	refreshSetupToken()
	go func() {
		backup, err := controller.ResetAdmin(target)
		done <- resetResult{backup, err}
	}()
	return nil
}

func pollAdminReset() {
	select {
	case result := <-resetPending:
		resetPending = nil
		enableWindow.Call(managementButton, 1)
		enableWindow.Call(editButton, 1)
		refresh()
		refreshSetupToken()
		message := "请点击「复制令牌」，然后打开管理页面，使用新令牌创建管理员。"
		icon := uintptr(0x40)
		if result.err != nil {
			message = result.err.Error()
			icon = 0x10
		}
		if result.backup != "" {
			message += "\r\n\r\n原账号备份：" + result.backup
		}
		user32.NewProc("MessageBoxW").Call(mainWindow, uintptr(unsafe.Pointer(wide(message))), address("重置管理员密码"), icon)
	default:
	}
}
