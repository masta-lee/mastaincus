import { imageSize } from 'image-size'

export const MAX_TICKET_IMAGES = 6
export const MAX_TICKET_IMAGE_SIZE = 2 * 1024 * 1024
export const MAX_TICKET_IMAGES_TOTAL_SIZE = 12 * 1024 * 1024
export const TICKET_UPLOAD_BODY_LIMIT = MAX_TICKET_IMAGES_TOTAL_SIZE + 1024 * 1024
export const MAX_TICKET_PROXY_IMAGE_SIZE = 50 * 1024 * 1024 // Existing attachments remain readable through bounded streams.
export const ALLOWED_IMAGE_MIME_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'image/avif'])

export function inspectTicketImage(buffer: Buffer, contentType: string): { width: number; height: number } {
  let dimensions: ReturnType<typeof imageSize>
  try { dimensions = imageSize(buffer) }
  catch { throw new Error('Image content does not match its declared type') }
  const mimeTypes: Record<string, string> = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif', avif: 'image/avif' }
  if (!dimensions.type || mimeTypes[dimensions.type] !== contentType) throw new Error('Image content does not match its declared type')
  const { width, height } = dimensions
  if (typeof width !== 'number' || typeof height !== 'number' || !Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < 1 || height < 1 || width > 8192 || height > 8192 || width * height > 16 * 1024 * 1024) {
    throw new Error('Image dimensions exceed the allowed limit')
  }
  return { width, height }
}
