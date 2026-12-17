import AppKit

// Draw the same small glyph at every target resolution.
func color(_ rgb: UInt32) -> NSColor {
    NSColor(srgbRed: CGFloat(rgb >> 16)/255, green: CGFloat((rgb >> 8) & 255)/255,
            blue: CGFloat(rgb & 255)/255, alpha: 1)
}
func render(_ pixels: Int, _ file: String) throws {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)!
    let s = CGFloat(pixels) / 256
    NSGraphicsContext.current!.cgContext.scaleBy(x: s, y: s)
    let tile = NSBezierPath(roundedRect: NSRect(x: 20, y: 20, width: 216, height: 216),
                            xRadius: 51, yRadius: 51)
    NSGradient(starting: color(0x152137), ending: color(0x274964))!.draw(in: tile, angle: 75)
    color(0x7292a7).setStroke()
    tile.lineWidth = 1.5
    tile.stroke()
    let pulse = NSBezierPath()
    pulse.move(to: NSPoint(x: 51, y: 123))
    for (x,y) in [(83,123),(105,175),(135,78),(156,123),(168,123)] {
        pulse.line(to: NSPoint(x: x, y: y))
    }
    pulse.lineCapStyle = .round
    pulse.lineJoinStyle = .round
    pulse.lineWidth = 16
    color(0x79ffde).setStroke()
    pulse.stroke()
    let gate = NSBezierPath(roundedRect: NSRect(x: 188, y: 80, width: 18, height: 86),
                            xRadius: 9, yRadius: 9)
    color(0xff8564).setFill()
    gate.fill()
    NSGraphicsContext.restoreGraphicsState()
    try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: file))
}
for n in [16,32,128,256,512] {
    for scale in [1,2] {
        let suffix = scale == 2 ? "@2x" : ""
        try render(n * scale, "build/AppIcon.iconset/icon_\(n)x\(n)\(suffix).png")
    }
}
