import { useEffect, useState } from 'react';
import { workforceApi } from '../api';
import type { ArtifactVersion, WorkforceArtifact } from '../types';

export interface ArtifactInspectorProps {
  artifacts: WorkforceArtifact[];
  selectedArtifactId?: string;
  onSelectArtifactId: (id: string) => void;
  onOpenLibrary: (artifactId?: string) => void;
  onClose: () => void;
}

export function ArtifactInspector(props: ArtifactInspectorProps) {
  const { artifacts, selectedArtifactId, onSelectArtifactId, onOpenLibrary, onClose } = props;
  const active = artifacts.find((a) => a.id === selectedArtifactId) ?? artifacts[0];
  const [versions, setVersions] = useState<ArtifactVersion[]>([]);
  const [selectedVersion, setSelectedVersion] = useState<number | undefined>(undefined);

  useEffect(() => {
    if (!active) {
      setVersions([]);
      setSelectedVersion(undefined);
      return;
    }
    let cancelled = false;
    setSelectedVersion(active.currentVersion);
    void workforceApi.fetchArtifactDetail(active.id).then(({ ok, data }) => {
      if (!cancelled && ok) setVersions(data.versions ?? []);
    });
    return () => {
      cancelled = true;
    };
  }, [active?.id, active?.currentVersion]);

  return (
    <aside className="computer-pane w6-artifact-inspector">
      <header className="pane-header">
        <div>
          <div className="pane-title">Artifacts</div>
          <div className="pane-subtitle">
            {artifacts.length > 0 ? `${artifacts.length} in this thread · Zero-exfil sandbox` : 'No artifacts in this thread'}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          {active && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onOpenLibrary(active.id)}
            >
              Open Full
            </button>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onClose}
            aria-label="Hide Artifacts Panel"
          >
            ✕
          </button>
        </div>
      </header>

      <div className="computer-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {!active ? (
          <div className="w5-empty">
            No artifacts have been published in this thread yet. Ask your coworker to draft a memo, deck, spreadsheet, or dashboard.
          </div>
        ) : (
          <>
            {artifacts.length > 1 && (
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {artifacts.map((art) => (
                  <button
                    key={art.id}
                    type="button"
                    className={`btn btn-sm ${art.id === active.id ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => onSelectArtifactId(art.id)}
                  >
                    {art.title}
                  </button>
                ))}
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontWeight: 600, fontSize: 13.5 }}>{active.title}</div>
                <div className="pane-subtitle">
                  {active.kind.replace(/_/g, ' ')} · v{selectedVersion ?? active.currentVersion}
                </div>
              </div>
              {versions.length > 1 && (
                <select
                  className="field-input"
                  aria-label="Select artifact version"
                  style={{ width: 'auto', padding: '3px 7px', fontSize: 11.5 }}
                  value={selectedVersion ?? active.currentVersion}
                  onChange={(e) => setSelectedVersion(Number(e.target.value))}
                >
                  {versions.map((v) => (
                    <option key={v.id} value={v.version}>
                      v{v.version}
                    </option>
                  ))}
                </select>
              )}
            </div>

            <iframe
              key={`${active.id}-v${selectedVersion ?? active.currentVersion}`}
              title={active.title}
              src={workforceApi.artifactRenderUrl(active.id, selectedVersion)}
              sandbox="allow-scripts"
              className="w6-artifact-iframe compact"
            />

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <a
                href={workforceApi.artifactExportUrl(active.id, active.kind === 'spreadsheet' ? 'csv' : 'md')}
                download
                className="btn btn-secondary btn-sm"
              >
                Export {active.kind === 'spreadsheet' ? '.csv' : '.md'}
              </a>
              <a
                href={workforceApi.artifactExportUrl(active.id, 'html')}
                download
                className="btn btn-secondary btn-sm"
              >
                Export .html
              </a>
              {active.kind === 'spreadsheet' && (
                <a
                  href={workforceApi.artifactExportUrl(active.id, 'xls')}
                  download
                  className="btn btn-secondary btn-sm"
                >
                  Export .xls
                </a>
              )}
            </div>
          </>
        )}
      </div>
    </aside>
  );
}
