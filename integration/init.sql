CREATE TABLE IF NOT EXISTS public.events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  payload text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.events REPLICA IDENTITY FULL;
CREATE PUBLICATION dbz_publication FOR TABLE public.events;
INSERT INTO public.events(payload) VALUES ('before-firewall-snapshot');
