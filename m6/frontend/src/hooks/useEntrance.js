import { useEffect, useState } from 'react'

// The dashboard's opening animation plays once per app launch, not on every tab change.
let played = false
export function useEntrance(ready) {
  const [enter] = useState(() => !played)
  useEffect(() => { if (ready) played = true }, [ready])
  return enter
}
