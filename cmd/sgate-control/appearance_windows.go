package main

import "unsafe"

const (
	idKeepInTray = 111
	idExit       = 112
	idCancelExit = 113

	// COLORREF values are stored as 0x00BBGGRR.
	colorCanvas  = 0xf9f6f3
	colorHeader  = 0x393811
	colorSurface = 0xffffff
	colorText    = 0x352b17
	colorMuted   = 0x756554
	colorMint    = 0xdeeab0
	colorRunning = 0x637b06
	colorWaiting = 0x0d5292
	colorError   = 0x3736b1
	colorBorder  = 0xebe5de
)

type labelStyle struct {
	text  uintptr
	brush uintptr
}

type rectangle struct {
	left, top, right, bottom int32
}

var (
	canvasBrush, headerBrush, cardBrush           uintptr
	titleFont, sectionFont, detailFont            uintptr
	setupFont, symbolFont, statusDot, statusTitle uintptr
	labels                                        = make(map[uintptr]labelStyle)
	dashboard, exitChoice                         []uintptr
	confirmMinimize                               uintptr
	versionLabel                                  uintptr
	versionResult                                 = make(chan string, 1)
	buttonText                                    = make(map[uint32]string)
)

func initializeAppearance() {
	canvasBrush, _, _ = gdi32.NewProc("CreateSolidBrush").Call(colorCanvas)
	headerBrush, _, _ = gdi32.NewProc("CreateSolidBrush").Call(colorHeader)
	cardBrush, _, _ = gdi32.NewProc("CreateSolidBrush").Call(colorSurface)
	font = createFont(15, 400, "Microsoft YaHei UI")
	titleFont = createFont(29, 700, "Segoe UI")
	sectionFont = createFont(17, 600, "Microsoft YaHei UI")
	detailFont = createFont(14, 400, "Microsoft YaHei UI")
	symbolFont = createFont(16, 400, "Segoe MDL2 Assets")
	setupFont = createFont(12, 400, "Consolas")
}

func createFont(size int, weight uintptr, face string) uintptr {
	height := -int(px(size))
	handle, _, _ := gdi32.NewProc("CreateFontW").Call(uintptr(height), 0, 0, 0, weight,
		0, 0, 0, 1, 0, 0, 5, 0, address(face))
	return handle
}

func releaseAppearance() {
	for _, object := range []uintptr{canvasBrush, headerBrush, cardBrush, font, titleFont, sectionFont, detailFont, setupFont, symbolFont} {
		if object != 0 {
			gdi32.NewProc("DeleteObject").Call(object)
		}
	}
}

func label(text string, x, y, w, h int, face, foreground, background uintptr, style uintptr) uintptr {
	handle := control("STATIC", text, style, x, y, w, h, 0)
	sendMessage.Call(handle, 0x30, face, 1) // WM_SETFONT
	labels[handle] = labelStyle{text: foreground, brush: background}
	return handle
}

func button(text string, x, y, w, id int) uintptr {
	buttonText[uint32(id)] = text
	return control("BUTTON", text, 0x1000b, x, y, w, 38, id) // WS_TABSTOP | BS_OWNERDRAW
}

// DRAWITEMSTRUCT uses pointer-sized handles and a Win32 RECT.
type buttonDrawItem struct {
	controlType, controlID, itemID, action, state uint32
	window, dc                                    uintptr
	bounds                                        rectangle
	data                                          uintptr
}

func roundedBox(dc uintptr, r rectangle, radius int, background, border uintptr) {
	brush, _, _ := gdi32.NewProc("CreateSolidBrush").Call(background)
	pen, _, _ := gdi32.NewProc("CreatePen").Call(0, px(1), border)
	selectObject := gdi32.NewProc("SelectObject")
	oldBrush, _, _ := selectObject.Call(dc, brush)
	oldPen, _, _ := selectObject.Call(dc, pen)
	gdi32.NewProc("RoundRect").Call(dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), px(2*radius), px(2*radius))
	selectObject.Call(dc, oldPen)
	selectObject.Call(dc, oldBrush)
	gdi32.NewProc("DeleteObject").Call(pen)
	gdi32.NewProc("DeleteObject").Call(brush)
}

// Icons are visual only. Keep the native button titles for keyboard and screen reader users.
var buttonIcons = map[uint32]string{
	101: "\ue768", 102: "\ue71a", 103: "\ue8a7", 104: "\ue70f", 105: "\ue8a5", idResetAdmin: "\ue72e",
}

func drawButton(item *buttonDrawItem) bool {
	text, ok := buttonText[item.controlID]
	if item.controlType != 4 || !ok { // ODT_BUTTON
		return false
	}
	foreground, background, border := uintptr(colorText), uintptr(0xfbfaf8), uintptr(0xe9e1d8)
	switch {
	case item.state&0x4 != 0: // ODS_DISABLED
		foreground, background, border = 0x9d9085, 0xf6f4f2, 0xf6f4f2
	case item.state&0x1 != 0: // ODS_SELECTED
		foreground, background, border = colorSurface, colorHeader, colorHeader
	case item.controlID == 101 || item.controlID == idKeepInTray:
		foreground, background, border = colorSurface, colorRunning, colorRunning
	case item.controlID == 102 || item.controlID == idExit:
		foreground, background, border = colorError, 0xf4f4ff, 0xd6d6f4
	}
	dc, r := item.dc, item.bounds
	user32.NewProc("FillRect").Call(dc, uintptr(unsafe.Pointer(&r)), cardBrush)
	roundedBox(dc, r, 7, background, border)
	saved, _, _ := gdi32.NewProc("SaveDC").Call(dc)
	selectObject := gdi32.NewProc("SelectObject")
	selectObject.Call(dc, font)
	gdi32.NewProc("SetBkMode").Call(dc, 1)
	setColor := gdi32.NewProc("SetTextColor")
	draw := user32.NewProc("DrawTextW")
	const centered = 0x825 // CENTER | VCENTER | SINGLELINE | NOPREFIX
	if glyph := buttonIcons[item.controlID]; glyph != "" && symbolFont != 0 {
		var measure rectangle
		draw.Call(dc, address(text), ^uintptr(0), uintptr(unsafe.Pointer(&measure)), 0xC20) // DT_CALCRECT
		offset := int32(px(24))
		icon := r
		icon.left = (r.right - measure.right - offset) / 2
		icon.right = icon.left + int32(px(16))
		selectObject.Call(dc, symbolFont)
		iconColor := foreground
		if foreground == colorText {
			iconColor = colorRunning
		}
		setColor.Call(dc, iconColor)
		draw.Call(dc, address(glyph), ^uintptr(0), uintptr(unsafe.Pointer(&icon)), centered)
		selectObject.Call(dc, font)
		r.left += offset
	}
	setColor.Call(dc, foreground)
	draw.Call(dc, address(text), ^uintptr(0), uintptr(unsafe.Pointer(&r)), centered)
	gdi32.NewProc("RestoreDC").Call(dc, saved)
	if item.state&0x210 == 0x10 {
		r = item.bounds
		inset := int32(px(4))
		r = rectangle{r.left + inset, r.top + inset, r.right - inset, r.bottom - inset}
		user32.NewProc("DrawFocusRect").Call(dc, uintptr(unsafe.Pointer(&r)))
	}
	return true
}

func showControls(controls []uintptr, visible bool) {
	command := uintptr(0) // SW_HIDE
	if visible {
		command = 5 // SW_SHOW
	}
	for _, handle := range controls {
		user32.NewProc("ShowWindow").Call(handle, command)
	}
}

func buildDashboard(icon uintptr) {
	iconControl := control("STATIC", "", 3, 26, 18, 48, 48, 0)
	sendMessage.Call(iconControl, 0x0170, icon, 0)
	versionLabel = label("正在读取版本…", 390, 33, 258, 24, detailFont, colorMint, headerBrush, 2)
	go func() { versionResult <- controller.Version() }()
	showControls([]uintptr{
		iconControl,
		label("sgate", 88, 8, 270, 36, titleFont, colorSurface, headerBrush, 0),
		label("Windows 客户端  ·  代理与 VPN", 90, 47, 290, 24, detailFont, colorMint, headerBrush, 0),
		versionLabel,
	}, true)

	statusDot = label("●", 42, 122, 20, 24, font, colorMuted, cardBrush, 0)
	statusTitle = label("", 64, 119, 285, 28, sectionFont, colorText, cardBrush, 0)
	statusWindow = label("", 43, 154, 590, 40, detailFont, colorMuted, cardBrush, 0x80) // SS_NOPREFIX
	startButton = button("启动客户端", 358, 111, 132, 101)
	stopButton = button("停止客户端", 502, 111, 132, 102)
	managementButton = button("打开管理页面", 42, 256, 150, 103)
	editButton = button("编辑配置", 202, 256, 121, 104)
	logButton := button("查看日志", 333, 256, 121, 105)
	resetButton = button("重置管理员密码", 464, 256, 170, idResetAdmin)
	dashboard = []uintptr{
		statusDot, statusTitle, statusWindow, startButton, stopButton,
		label("快捷操作", 42, 222, 300, 26, sectionFont, colorText, cardBrush, 0),
		managementButton, editButton, logButton, resetButton,
		label("配置文件", 26, 325, 68, 23, detailFont, colorText, canvasBrush, 0),
		label(controller.Config, 101, 325, 550, 23, detailFont, colorMuted, canvasBrush, 0x8080), // SS_NOPREFIX | SS_ENDELLIPSIS
	}
	showControls(dashboard, true)

	confirmMinimize = button("最小化到托盘", 42, 255, 164, idKeepInTray)
	exitChoice = []uintptr{
		label("要退出 sgate 吗？", 42, 120, 565, 29, sectionFont, colorText, cardBrush, 0),
		label("最小化后，代理和 VPN 会继续运行。\r\n退出会停止此窗口管理的客户端，并等待 VPN 清理完成。", 42, 161, 575, 82, font, colorMuted, cardBrush, 0),
		confirmMinimize,
		button("退出程序", 218, 255, 148, idExit),
		button("取消", 378, 255, 108, idCancelExit),
	}
}

func refreshClientVersion() {
	select {
	case version := <-versionResult:
		if version == "" {
			version = "版本未知"
		}
		setText.Call(versionLabel, address("sgate-client  ·  "+version))
	default:
	}
}

func showExitChoice(show bool) {
	if choosingExit == show {
		return
	}
	choosingExit = show
	showControls(dashboard, !show)
	showControls(exitChoice, show)
	refreshSetupToken()
	user32.NewProc("InvalidateRect").Call(mainWindow, 0, 1)
	if show {
		user32.NewProc("SetFocus").Call(confirmMinimize)
	} else {
		user32.NewProc("SetFocus").Call(mainWindow)
	}
}

func paintBackground(hwnd, dc uintptr) {
	var client rectangle
	user32.NewProc("GetClientRect").Call(hwnd, uintptr(unsafe.Pointer(&client)))
	fill := user32.NewProc("FillRect")
	fill.Call(dc, uintptr(unsafe.Pointer(&client)), canvasBrush)
	header := rectangle{right: client.right, bottom: int32(px(84))}
	fill.Call(dc, uintptr(unsafe.Pointer(&header)), headerBrush)
	card := func(top, bottom int) {
		bounds := rectangle{int32(px(20)), int32(px(top)), client.right - int32(px(20)), int32(px(bottom))}
		roundedBox(dc, bounds, 12, colorSurface, colorBorder)
	}
	if choosingExit {
		card(98, 312)
	} else {
		card(98, 196)
		card(208, 312)
	}
	if shownToken != "" {
		card(352, 452)
	}
}

func styleLabel(dc, handle uintptr) uintptr {
	style, ok := labels[handle]
	if !ok {
		if handle == setupField {
			return cardBrush
		}
		return headerBrush // The header's image control.
	}
	gdi32.NewProc("SetTextColor").Call(dc, style.text)
	gdi32.NewProc("SetBkMode").Call(dc, 1) // TRANSPARENT
	return style.brush
}

func updateStatusColor(state string) {
	foreground := uintptr(colorMuted)
	switch state {
	case "running":
		foreground = colorRunning
	case "stopping":
		foreground = colorWaiting
	case "failed":
		foreground = colorError
	}
	for _, handle := range []uintptr{statusDot, statusTitle, statusWindow} {
		style := labels[handle]
		color := foreground
		if handle == statusTitle && state != "failed" {
			color = colorText
		}
		if handle == statusWindow && state != "failed" {
			color = colorMuted
		}
		if style.text != color {
			style.text = color
			labels[handle] = style
			user32.NewProc("InvalidateRect").Call(handle, 0, 1)
		}
	}
}

func loadAppIcons() (large, small uintptr) {
	load := user32.NewProc("LoadImageW")
	const imageIcon, lrShared = 1, 0x8000
	large, _, _ = load.Call(instance, 1, imageIcon, px(48), px(48), lrShared)
	small, _, _ = load.Call(instance, 1, imageIcon, px(16), px(16), lrShared)
	if large == 0 {
		large, _, _ = user32.NewProc("LoadIconW").Call(0, 32512)
	}
	if small == 0 {
		small = large
	}
	return large, small
}
