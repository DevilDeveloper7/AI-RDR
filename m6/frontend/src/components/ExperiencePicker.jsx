import { LEVELS } from '../onboarding/tourSteps.js'

// Radio list used on first launch and in the profile page.
export default function ExperiencePicker({ value, onChange, name = 'experience' }) {
  return (
    <div className="levels" role="radiogroup" aria-label="Experience level">
      {LEVELS.map((l) => (
        <label key={l.key} className={`level${value === l.key ? ' on' : ''}`}>
          <input type="radio" name={name} value={l.key} checked={value === l.key} onChange={() => onChange(l.key)} />
          <span><b>{l.label}</b><small>{l.text}</small></span>
        </label>
      ))}
    </div>
  )
}
