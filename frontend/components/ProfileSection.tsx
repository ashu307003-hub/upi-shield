type ProfileDetail = {
  label: string;
  value: string;
};

export function ProfileSection({
  title,
  details,
}: {
  title: string;
  details: ProfileDetail[];
}) {
  return (
    <section className="panel profile-section">
      <h2>{title}</h2>
      <dl className="profile-details">
        {details.map((detail) => (
          <div className="profile-detail" key={detail.label}>
            <dt>{detail.label}</dt>
            <dd>{detail.value || "Not provided"}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
