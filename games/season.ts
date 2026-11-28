// The calendar, by the blocks' own clock (UTC). Winter, from the 20th of December to the 1st of
// January, comes round every year on its own: nobody switches it on.
export const isWinter = (t: number) => { const d = new Date(t * 1000), m = d.getUTCMonth(), day = d.getUTCDate(); return (m === 11 && day >= 20) || (m === 0 && day === 1); };
// which winter a time is in: the year it began
export const winterOf = (t: number) => { const d = new Date(t * 1000); return d.getUTCMonth() === 0 ? d.getUTCFullYear() - 1 : d.getUTCFullYear(); };
