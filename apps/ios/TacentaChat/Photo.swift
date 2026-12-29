import Foundation
import ImageIO

/// A picture no bigger than a screen needs, the right way up, as a plain
/// JPEG made from its dots alone: where and when it was taken stays out.
func smaller(_ picture: Data) -> Data? {
    let out = NSMutableData()
    guard let source = CGImageSourceCreateWithData(picture as CFData, nil),
          let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
              kCGImageSourceCreateThumbnailFromImageAlways: true,
              kCGImageSourceCreateThumbnailWithTransform: true,
              kCGImageSourceThumbnailMaxPixelSize: 1600,
          ] as CFDictionary),
          let to = CGImageDestinationCreateWithData(out, "public.jpeg" as CFString, 1, nil)
    else { return nil }
    CGImageDestinationAddImage(to, image, [kCGImageDestinationLossyCompressionQuality: 0.85] as CFDictionary)
    return CGImageDestinationFinalize(to) ? out as Data : nil
}
