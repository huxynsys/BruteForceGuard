/** Offer a Blob as a file download (the request carries a bearer token, so a plain link cannot be used). */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  // Revoke later: Firefox and Safari can cancel the download if the URL vanishes at once.
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
