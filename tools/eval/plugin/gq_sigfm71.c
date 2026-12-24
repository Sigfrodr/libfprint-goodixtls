/* SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * fp_eval plug-in: GodsQuantum's GXFP51A0 matcher at matebook13-rel71.30.
 *
 * Author: szlukabence (contributed on issue #5). Build it against the driver's
 * sources at that tag (not bundled here), from their directory:
 *
 *   gcc -O2 -shared -fPIC -I. -Ifastbrief -I<dir of fp_eval_plugin.h> \
 *       <path to>/gq_sigfm71.c goodix_sift.c fastbrief/sigfm.c \
 *       $(pkg-config --cflags --libs glib-2.0) -lm -o gq_sigfm71.so
 *
 * Built twice from this file:
 *   gq_sigfm71.so         best single enrolled view (fp_eval's default rule)
 *   gq_sigfm71_rescue.so  -DGQ_RESCUE: the full rel71.30 decision from
 *                         gx_score_probe_against_print(): best single view,
 *                         and when 4 <= best < 7, the per-view pixel rescue.
 *                         A rescued probe scores GX_MATCH_THRESHOLD (7), i.e.
 *                         "accepted"; scores are never summed across views.
 */
#include <stdlib.h>

#include "fp_eval_plugin.h"
#include "goodix_sift.h"

#define GX_MATCH_THRESHOLD                  7
#define GX_PIXEL_RESCUE_CANDIDATE_BEST_MIN  4
#define GX_PIXEL_RESCUE_SCORE_MIN           3
#define GX_PIXEL_RESCUE_SCORE_MAX           6
#define GX_PIXEL_RESCUE_MIN_OVERLAP      1500
#define GX_PIXEL_RESCUE_MIN_ZNCC_MILLI    750
#define GX_PIXEL_RESCUE_MIN_AGREE_PERMILLE 845

void *
fpeval_extract (const uint8_t *img, int width, int height)
{
  size_t n = (size_t) width * (size_t) height;
  double *buf = malloc (n * sizeof *buf);
  GxSiftFeatures *f;

  if (!buf)
    return NULL;
  for (size_t i = 0; i < n; i++)
    buf[i] = img[i];
  f = gx_sift_extract (buf, width, height);
  free (buf);
  return f;
}

double
fpeval_score (void *probe, void *gallery)
{
  return gx_sift_match (probe, gallery);
}

#ifdef GQ_RESCUE
static int
rescue_view_pass (const GxSiftFeatures *probe, const GxSiftFeatures *view,
                  int score)
{
  int inliers = 0, overlap = 0, zncc = 0, agree = 0;

  if (score < GX_PIXEL_RESCUE_SCORE_MIN || score > GX_PIXEL_RESCUE_SCORE_MAX)
    return 0;
  if (!gx_sift_pixel_overlap_metrics (probe, view, &inliers, &overlap,
                                      &zncc, &agree))
    return 0;
  return overlap >= GX_PIXEL_RESCUE_MIN_OVERLAP &&
         zncc >= GX_PIXEL_RESCUE_MIN_ZNCC_MILLI &&
         agree >= GX_PIXEL_RESCUE_MIN_AGREE_PERMILLE;
}

double
fpeval_score_gallery (void *probe, void **gallery, int n)
{
  int *scores = calloc (n > 0 ? (size_t) n : 1, sizeof *scores);
  int best = 0;

  if (!scores)
    return 0;
  for (int i = 0; i < n; i++)
    {
      scores[i] = gx_sift_match (probe, gallery[i]);
      if (scores[i] > best)
        best = scores[i];
    }
  if (best >= GX_PIXEL_RESCUE_CANDIDATE_BEST_MIN && best < GX_MATCH_THRESHOLD)
    for (int i = 0; i < n; i++)
      if (rescue_view_pass (probe, gallery[i], scores[i]))
        {
          best = GX_MATCH_THRESHOLD;
          break;
        }
  free (scores);
  return best;
}
#endif

void
fpeval_free (void *feat)
{
  if (feat)
    gx_sift_free (feat);
}

const char *
fpeval_name (void)
{
#ifdef GQ_RESCUE
  return "gq-sigfm71-rescue";
#else
  return "gq-sigfm71";
#endif
}
