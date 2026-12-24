const PATHS = {
  servers: "M2.5 3h11v4h-11zM2.5 9h11v4h-11zM5 5h.01M5 11h.01",
  fixes: "M1.5 12H5l6-7.5h3.5M12 2l2.5 2.5L12 7",
  record: "M4 1.5v13M4 4h9M4 8h9M4 12h6",
  add: "M8 3v10M3 8h10",
  sun: "M8 5.2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6zM8 1v1.6M8 13.4V15M1 8h1.6M13.4 8H15M3 3l1.1 1.1M11.9 11.9 13 13M13 3l-1.1 1.1M4.1 11.9 3 13",
  moon: "M13.5 9.6A6 6 0 0 1 6.4 2.5a6 6 0 1 0 7.1 7.1z",
};

export type IconName = keyof typeof PATHS;

/** A picture beside a word or a label, so a screen reader skips it. */
export function Icon(props: { name: IconName }) {
  return (
    <svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
      <path d={PATHS[props.name]} />
    </svg>
  );
}
