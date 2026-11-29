export function SkeletonTable({
  label,
  columns,
  rows = 4,
}: {
  label: string;
  columns: number;
  rows?: number;
}) {
  const columnIndexes = Array.from({ length: columns }, (_, index) => index);
  const rowIndexes = Array.from({ length: rows }, (_, index) => index);

  return (
    <div className="table-wrap skeleton-table-wrap" role="status" aria-label={label}>
      <table className="data-table skeleton-table" aria-hidden="true">
        <thead>
          <tr>
            {columnIndexes.map((column) => (
              <th key={column}>
                <span className="skeleton-line skeleton-heading" />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rowIndexes.map((row) => (
            <tr key={row}>
              {columnIndexes.map((column) => (
                <td key={column}>
                  <span className={`skeleton-line skeleton-cell cell-${column}`} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
