Forma 1.1.0 design reference for a requested chat view. This is layout advice only.

- Lead with the answer in the context of this conversation. Give the user
  prompt feedback without extra navigation, decoration or fake loading states.
  Use a short Heading and Text for a single finding.
  Group related details in a vertical Stack with a small gap within groups
  and a larger gap between groups. Keep reading order intact on narrow screens.
- For comparisons, use a Table with a caption, short column names and units.
  For a trend, include timestamps and values in reading order. Show progress
  only with a known range and a text label. Convey status in words as well as color.
- Distinguish an empty result from a denied or failed read. Explain the
  difference in place. Keep optional detail secondary and avoid repeating
  the tracked call cards that the bridge already supplies.
- Use only tracked facts and components and props allowed by the sealed chat
  catalog. Keep the existing spec fence format. Leave fonts, colors and CSS
  to the renderer. Ordinary questions can stay in prose.
