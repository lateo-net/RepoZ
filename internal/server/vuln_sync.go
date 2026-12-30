package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/peer"
	"github.com/repoz/repoz/internal/store"
	"github.com/repoz/repoz/internal/vuln"
)

// handleInternalVulnCatalog annonce les listes présentes et les suppressions mémorisées.
func (s *Server) handleInternalVulnCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	lists, err := s.store.ListVulnLists(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	out := peer.VulnCatalog{Instance: s.cfg.Name}
	for _, list := range lists {
		recs, err := s.store.VulnsOfList(r.Context(), list.Name)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "erreur interne")
			return
		}
		out.Lists = append(out.Lists, peer.VulnListInfo{
			Name: list.Name, Format: list.Format, ImportedAt: list.ImportedAt,
			Records: list.Records, Digest: store.VulnListDigest(list.Format, recs),
		})
	}
	deleted, err := s.store.ListVulnListDeletions(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	for _, d := range deleted {
		out.Deleted = append(out.Deleted, peer.VulnDeletion{Name: d.Name, DeletedAt: d.DeletedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleInternalVulnList rend les enregistrements normalisés d'une liste.
func (s *Server) handleInternalVulnList(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	name := cleanListName(r.PathValue("name"), "")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "nom de liste invalide")
		return
	}
	list, err := s.store.GetVulnList(r.Context(), name)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "liste absente")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	recs, err := s.store.VulnsOfList(r.Context(), name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	payload := peer.VulnListPayload{
		Name: list.Name, Format: list.Format, ImportedAt: list.ImportedAt,
		Digest: store.VulnListDigest(list.Format, recs),
	}
	for _, v := range recs {
		payload.Records = append(payload.Records, peer.VulnRecord{
			VulnID: v.VulnID, Ecosystem: v.Ecosystem, Package: v.Package,
			Introduced: v.Introduced, Fixed: v.Fixed, ExactVersion: v.ExactVersion,
			Severity: v.Severity, Summary: v.Summary,
		})
	}
	writeJSON(w, http.StatusOK, payload)
}

// notifyVulnPeers prévient les pairs qu'une liste a été importée ou supprimée.
func (s *Server) notifyVulnPeers(name, action string) {
	if len(s.cfg.Peers) == 0 || name == "" {
		return
	}
	notice := peer.Notice{Instance: s.cfg.Name, Name: name, Action: action}
	peers := append([]config.Peer(nil), s.cfg.Peers...)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, p := range peers {
			if err := s.peers.Notify(ctx, p.URL, notice); err != nil {
				s.logger.Warn("notification liste", "peer", p.Name, "error", err)
			}
		}
	}()
}

// pullVulnNotice tire l'état des listes depuis le pair qui vient de notifier.
func (s *Server) pullVulnNotice(instance, base string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := s.syncVulnPeer(ctx, instance, base); err != nil {
		s.logger.Warn("listes après notification", "peer", instance, "error", err)
	}
}

// vulnSyncLoop rattrape périodiquement les listes des pairs, même si la réplication d'artefacts est coupée.
func (s *Server) vulnSyncLoop(ctx context.Context) {
	s.runVulnSync(ctx)
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.runVulnSync(ctx)
		}
	}
}

// runVulnSync interroge chaque pair et applique les listes plus récentes.
func (s *Server) runVulnSync(ctx context.Context) {
	for _, p := range s.cfg.Peers {
		if err := s.syncVulnPeer(ctx, p.Name, p.URL); err != nil {
			s.logger.Warn("synchronisation des listes", "peer", p.Name, "error", err)
		}
	}
}

// syncVulnPeer applique les suppressions puis les listes plus récentes d'un pair.
func (s *Server) syncVulnPeer(ctx context.Context, instance, base string) error {
	cat, err := s.peers.FetchVulnCatalog(ctx, base)
	if err != nil {
		return err
	}
	if instance == "" {
		instance = cat.Instance
	}
	for _, del := range cat.Deleted {
		if err := s.applyRemoteVulnDeletion(ctx, instance, del); err != nil {
			return err
		}
	}
	for _, info := range cat.Lists {
		if err := s.applyRemoteVulnList(ctx, instance, base, info); err != nil {
			return err
		}
	}
	return nil
}

// applyRemoteVulnDeletion retire une liste locale si la suppression distante est plus récente.
func (s *Server) applyRemoteVulnDeletion(ctx context.Context, instance string, del peer.VulnDeletion) error {
	name := cleanListName(del.Name, "")
	if name == "" || del.DeletedAt.IsZero() {
		return nil
	}
	local, err := s.store.GetVulnList(ctx, name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && local.ImportedAt.After(del.DeletedAt) {
		return nil
	}
	tomb, err := s.store.GetVulnListDeletion(ctx, name)
	if err != nil {
		return err
	}
	if !tomb.IsZero() && !del.DeletedAt.After(tomb) {
		return nil
	}
	if err := s.store.DeleteVulnListAt(ctx, name, del.DeletedAt); err != nil {
		return err
	}
	_ = s.store.AppendAudit(ctx, "peer:"+instance, "vuln.delete", name)
	return nil
}

// applyRemoteVulnList tire une liste si elle est plus récente que la copie locale.
func (s *Server) applyRemoteVulnList(ctx context.Context, instance, base string, info peer.VulnListInfo) error {
	name := cleanListName(info.Name, "")
	if name == "" || info.ImportedAt.IsZero() {
		return nil
	}
	tomb, err := s.store.GetVulnListDeletion(ctx, name)
	if err != nil {
		return err
	}
	if !tomb.IsZero() && !info.ImportedAt.After(tomb) {
		return nil
	}
	local, err := s.store.GetVulnList(ctx, name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		if local.ImportedAt.After(info.ImportedAt) {
			return nil
		}
		if local.ImportedAt.Equal(info.ImportedAt) {
			recs, err := s.store.VulnsOfList(ctx, name)
			if err != nil {
				return err
			}
			if store.VulnListDigest(local.Format, recs) == info.Digest {
				return nil
			}
			_ = s.store.AppendAudit(ctx, "peer:"+instance, "vuln.conflict", name+" conservée")
			return nil
		}
	}
	payload, err := s.peers.FetchVulnList(ctx, base, name)
	if err != nil {
		return err
	}
	if payload.Name != name || payload.ImportedAt.IsZero() {
		return fmt.Errorf("liste %s incohérente", name)
	}
	if len(payload.Records) > vuln.MaxRecords {
		return fmt.Errorf("liste %s trop volumineuse", name)
	}
	recs := make([]store.Vuln, 0, len(payload.Records))
	for _, v := range payload.Records {
		recs = append(recs, store.Vuln{
			VulnID: v.VulnID, Ecosystem: v.Ecosystem, Package: v.Package,
			Introduced: v.Introduced, Fixed: v.Fixed, ExactVersion: v.ExactVersion,
			Severity: v.Severity, Summary: v.Summary,
		})
	}
	if store.VulnListDigest(payload.Format, recs) != payload.Digest || payload.Digest != info.Digest {
		return fmt.Errorf("empreinte de la liste %s refusée", name)
	}
	if err := s.store.ReplaceVulnListAt(ctx, name, payload.Format, recs, payload.ImportedAt); err != nil {
		return err
	}
	_ = s.store.AppendAudit(ctx, "peer:"+instance, "vuln.import", fmt.Sprintf("%s %s %d", name, payload.Format, len(recs)))
	return nil
}
