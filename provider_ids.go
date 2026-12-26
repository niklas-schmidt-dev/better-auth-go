package betterauth

// ProviderIDs returns the ids of all configured providers, also of those that are
// not available at the moment. A plugin that lets users choose ids must not hand
// them out.
func (a *Auth) ProviderIDs() []string {
	ids := make([]string, 0, len(a.providers))
	for _, p := range a.providers {
		ids = append(ids, p.ID())
	}
	return ids
}
