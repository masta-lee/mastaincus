import type { FastifyRequest } from 'fastify'
import type * as ticketDb from '../db/tickets.js'
import { deleteTicketImageFromLsky, uploadTicketImageToLsky } from './lsky.js'
import { assertTicketPayloadWithinBudget } from './request-budget.js'
import { ALLOWED_IMAGE_MIME_TYPES, MAX_TICKET_IMAGES, MAX_TICKET_IMAGE_SIZE, MAX_TICKET_IMAGES_TOTAL_SIZE, inspectTicketImage } from './ticket-image-limits.js'
export { ALLOWED_IMAGE_MIME_TYPES, MAX_TICKET_IMAGES, MAX_TICKET_IMAGE_SIZE, MAX_TICKET_IMAGES_TOTAL_SIZE, MAX_TICKET_PROXY_IMAGE_SIZE, TICKET_UPLOAD_BODY_LIMIT } from './ticket-image-limits.js'


export interface ParsedTicketPayload {
  fields: Record<string, string>
  images: Array<{
    buffer: Buffer
    filename: string
    contentType: string
    sizeBytes: number
  }>
}

export function isMultipartRequest(request: FastifyRequest): boolean {
  return typeof (request as FastifyRequest & { isMultipart?: () => boolean }).isMultipart === 'function'
    && (request as FastifyRequest & { isMultipart: () => boolean }).isMultipart()
}

export async function readTicketPayload(request: FastifyRequest): Promise<ParsedTicketPayload> {
  assertTicketPayloadWithinBudget(request)
  if (!isMultipartRequest(request)) {
    const body = (request.body ?? {}) as Record<string, unknown>
    const fields: Record<string, string> = {}

    for (const [key, value] of Object.entries(body)) {
      if (value !== null && value !== undefined) {
        fields[key] = String(value)
      }
    }

    return { fields, images: [] }
  }

  const multipartRequest = request as FastifyRequest & {
    parts: (options: { limits: { fileSize: number; files: number; fields: number; fieldSize: number; parts: number } }) => AsyncIterable<any>
  }
  const fields: Record<string, string> = {}
  const images: ParsedTicketPayload['images'] = []
  let imageBytes = 0, fieldBytes = 0

  for await (const part of multipartRequest.parts({ limits: { fileSize: MAX_TICKET_IMAGE_SIZE, files: MAX_TICKET_IMAGES, fields: 32, fieldSize: 64 * 1024, parts: 40 } })) {
    if (part.type === 'file') {
      if (part.fieldname !== 'images') {
        // Unknown fields are drained with the same file and wire byte limits.
        if(part.file)for await(const _chunk of part.file) { /* drain */ }
        continue
      }

      if (!part.mimetype || !ALLOWED_IMAGE_MIME_TYPES.has(part.mimetype)) {
        throw new Error('Only JPG, PNG, WebP, GIF and AVIF images are supported')
      }

      if (images.length >= MAX_TICKET_IMAGES) {
        throw new Error(`A ticket message can contain at most ${MAX_TICKET_IMAGES} images`)
      }

      const chunks: Buffer[] = []
      let size = 0
      for await (const value of part.file) {
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value)
        size += chunk.length; imageBytes += chunk.length
        if (size > MAX_TICKET_IMAGE_SIZE) throw Object.assign(new Error('Each image must be no larger than 2MiB'), { statusCode: 413 })
        if (imageBytes > MAX_TICKET_IMAGES_TOTAL_SIZE) throw Object.assign(new Error('Images in one message must be no larger than 12MiB'), { statusCode: 413 })
        chunks.push(chunk)
      }
      if (part.file.truncated) throw Object.assign(new Error('Each image must be no larger than 2MiB'), { statusCode: 413 })
      const buffer = Buffer.concat(chunks, size)
      if (buffer.length === 0) {
        continue
      }


      inspectTicketImage(buffer, part.mimetype)

      images.push({
        buffer,
        filename: part.filename || `ticket-image-${Date.now()}`,
        contentType: part.mimetype,
        sizeBytes: buffer.length
      })
      continue
    }

    const value = typeof part.value === 'string' ? part.value : String(part.value ?? '')
    fieldBytes += Buffer.byteLength(value)
    if (part.fieldnameTruncated || part.valueTruncated || fieldBytes > 256 * 1024) throw Object.assign(new Error('Ticket text fields are too large'), { statusCode: 413 })
    fields[part.fieldname] = value
  }

  assertTicketPayloadWithinBudget(request)
  return { fields, images }
}

export async function uploadTicketImages(
  images: ParsedTicketPayload['images']
): Promise<ticketDb.CreateTicketMessageAttachmentData[]> {
  const uploaded: ticketDb.CreateTicketMessageAttachmentData[] = []

  try {
    for (const image of images) {
      const result = await uploadTicketImageToLsky(image)
      uploaded.push({
        provider: result.provider,
        providerVersion: result.providerVersion,
        providerFileId: result.providerFileId,
        filename: result.filename,
        originalName: result.originalName,
        mimeType: result.mimeType,
        sizeBytes: result.sizeBytes,
        width: result.width,
        height: result.height,
        url: result.url,
        thumbnailUrl: result.thumbnailUrl
      })
    }
  } catch (error) {
    if (uploaded.length > 0) {
      await cleanupUploadedTicketImages(uploaded)
    }
    throw error
  }

  return uploaded
}

export async function cleanupUploadedTicketImages(
  attachments: Array<{ providerVersion: string; providerFileId?: string | null }>
): Promise<void> {
  await Promise.allSettled(
    attachments.map(attachment => deleteTicketImageFromLsky(attachment.providerVersion, attachment.providerFileId ?? null))
  )
}

export function normalizeAllowedImageMimeType(value: string | null | undefined): string | null {
  const normalized = value?.split(';')[0]?.trim().toLowerCase()
  return normalized && ALLOWED_IMAGE_MIME_TYPES.has(normalized) ? normalized : null
}

export function isHandledTicketPayloadError(error: unknown): error is Error {
  if (!(error instanceof Error)) {
    return false
  }

  if (['FST_REQ_FILE_TOO_LARGE', 'FST_FILES_LIMIT', 'FST_FIELDS_LIMIT', 'FST_PARTS_LIMIT'].includes(String((error as Error & { code?: string }).code))) return true

  return [
    'Only JPG',
    'A ticket message can contain at most',
    'Each image must be no larger than',
    'Images in one message must be no larger than',
    'Ticket text fields are too large',
    'Image content does not match its declared type',
    'Image dimensions exceed the allowed limit',
    'Lsky',
    'image bed',
    'Cannot reply to a closed ticket',
    'must use http or https',
    'Private or',
    'Unable to resolve hostname',
    'Targets resolving'
  ].some(fragment => error.message.includes(fragment))
}

export function ticketPayloadStatusCode(error: Error): 400 | 413 {
  return (error as Error & { statusCode?: number }).statusCode === 413 ||
    (error as Error & { code?: string }).code === 'FST_REQ_FILE_TOO_LARGE' ? 413 : 400
}
