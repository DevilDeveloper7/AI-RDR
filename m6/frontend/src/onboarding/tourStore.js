import { useSyncExternalStore } from 'react'
import { setPrefs } from '../utils/prefs.js'
import { TOURS } from './tourSteps.js'

// Tiny store for the running tour (which tour, which step). The chosen experience level is stored in the saved preferences.
let state = { level: null, index: 0 }
const listeners = new Set()
const set = (next) => { state = next; listeners.forEach((l) => l()) }
const subscribe = (l) => { listeners.add(l); return () => listeners.delete(l) }
export const useTour = () => useSyncExternalStore(subscribe, () => state)

// Experienced users get no tour; "replay" for them runs the short one.
export const tourFor = (level) => (level === 'beginner' ? 'beginner' : level === 'intermediate' ? 'intermediate' : null)
export const startTour = (level, { replay = false } = {}) => {
  const key = tourFor(level) || (replay ? 'intermediate' : null)
  if (key) set({ level: key, index: 0 })
}
export const goTo = (index) => set({ ...state, index: Math.max(0, Math.min(index, TOURS[state.level].length - 1)) })
export const endTour = () => set({ level: null, index: 0 })
export const chooseLevel = (level) => setPrefs({ experience: level })
