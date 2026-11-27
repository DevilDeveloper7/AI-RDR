// Guided tour content. `target` is a CSS selector for the real element to spotlight (the data-tour attributes in the pages);
// `route` is the page that element lives on. A step without a target is shown centred.
export const LEVELS = [
  { key: 'beginner', label: 'Beginner', text: 'A guided tour that points at the real screens and explains what each part is for.' },
  { key: 'intermediate', label: 'Intermediate', text: 'A short introduction to the main sections and controls. Explore on your own afterwards.' },
  { key: 'experienced', label: 'Experienced', text: 'Go straight to the dashboard. The Help page is always available.' },
]

const WORKFLOW = {
  id: 'workflow', title: 'How a response works',
  body: 'AI-RDR responds automatically in three stages: Freeze the suspicious process, Verify it, then Kill or Isolate. If it turns out to be a false positive you can Thaw it by overriding the response. Open any alert and use the Actions panel to acknowledge, override or confirm.',
}

export const TOURS = {
  beginner: [
    { id: 'nav', route: '/', target: '[data-tour="nav"]', placement: 'right', title: 'Navigation',
      body: 'This strip takes you to the dashboard, alerts, honey files, threat intelligence and integration status. Hover an icon to see its name. Your profile is at the bottom.' },
    { id: 'search', route: '/', target: '[data-tour="search"]', placement: 'bottom', title: 'Search',
      body: 'The search box in the top bar finds alerts and indicators. Type an alert ID, host, process or an indicator such as an IP address or file hash, then press Enter.' },
    { id: 'summary', route: '/', target: '[data-tour="summary"]', placement: 'bottom', title: 'Where things stand',
      body: 'These numbers give the overall picture. Select one to open the matching list of alerts or honey files.' },
    { id: 'feed', route: '/', target: '[data-tour="feed"]', placement: 'top', title: 'Live alert feed',
      body: 'The most recent alerts appear here. Select a row to open its details, evidence and response options.' },
    { id: 'alerts', route: '/alerts', target: '[data-tour="alerts-card"]', placement: 'top', title: 'Find and investigate alerts',
      body: 'Filter by severity, detection type, response state, host or time. Select a row for a quick summary, or Investigate for the full detail page.' },
    WORKFLOW,
    { id: 'honey', route: '/honey-files', target: '[data-tour="honey"]', placement: 'top', title: 'Honey files',
      body: 'Decoy files that no legitimate process should touch. Any interaction with one is treated as a high-confidence alert.' },
    { id: 'intel', route: '/threat-intelligence', target: '[data-tour="intel"]', placement: 'top', title: 'Threat intelligence',
      body: 'Context about indicators found in alerts, such as reputation and source. It enriches an alert but is not used to make the detection decision.' },
    { id: 'integrations', route: '/integrations', target: '[data-tour="integrations"]', placement: 'top', title: 'Integration status',
      body: 'Shows whether the other AI-RDR modules are Connected, Stubbed (mock data, not live), Warning or Failed. Run a check on any row.' },
    { id: 'help', route: '/integrations', target: '[data-tour="nav-help"]', placement: 'bottom', title: 'Help is always here',
      body: 'Open Help for plain-language explanations of every screen. You can replay this tour or change your experience level from Help or your profile.' },
  ],
  intermediate: [
    { id: 'nav', route: '/', target: '[data-tour="nav"]', placement: 'right', title: 'Navigation',
      body: 'Dashboard, Alerts, Honey Files, Threat Intelligence and Integrations. Search at the top finds alerts, hosts and indicators.' },
    { id: 'feed', route: '/', target: '[data-tour="feed"]', placement: 'top', title: 'Live alert feed',
      body: 'Select an alert to see its evidence, timeline, risk signals and SHAP explanation, and to acknowledge it or override the automatic response.' },
    WORKFLOW,
    { id: 'help', route: '/', target: '[data-tour="nav-help"]', placement: 'bottom', title: 'Help and settings',
      body: 'Help explains each screen and integration state. You can replay this tour or change your experience level from Help or your profile.' },
  ],
}
