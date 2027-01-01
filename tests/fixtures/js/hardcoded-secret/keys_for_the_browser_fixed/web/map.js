export function mapUrl(place) {
  const query = new URLSearchParams({ place, key: import.meta.env.VITE_MAPS_API_KEY });
  return `${import.meta.env.VITE_API_URL}/map?${query}`;
}
