/** Browser credentials and private keys may only travel over HTTPS, including localhost. */
export function isHTTPS(): boolean {
  return typeof window === 'undefined' || window.location.protocol === 'https:';
}

export function httpsPanelURL(): string {
  const url = new URL(window.location.href);
  url.protocol = 'https:';
  return url.href;
}
