package occtet

// LoadOffline reads and validates an --offline-bundle file. The returned
// bundle switches the Client into fully offline mode.
func LoadOffline(data []byte) (*OfflineBundle, error) {
	return ParseOfflineBundle(data)
}
