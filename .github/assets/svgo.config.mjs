// Keep <style> (keyframes, reduced-motion rule) and pathLength; svgo's inliner would drop them.
export default {
  multipass: true,
  plugins: [
    { name: 'preset-default', params: { overrides: { inlineStyles: false, minifyStyles: false, convertShapeToPath: false, cleanupIds: false } } },
  ],
};
