theory KuzelanAudit
imports "InfoFlowC.InfoFlowC_Image_Toplevel"
begin

(* Export conditional propositions as text with the names of all oracle
   dependencies. Each probe exercises this same function in a separate session. *)
ML \<open>
fun kuzelan_audit ctxt facts =
  let
    val thy = Proof_Context.theory_of ctxt
    val _ = if Thm_Deps.has_skip_proof (map snd facts)
            then error "Kuzelan audit rejected skipped proof" else ()
    fun entry (name, th) =
      let
        val oracles = Thm_Deps.all_oracles [th] |> map (fst o fst) |> sort_distinct string_ord
        val statement = Thm.full_prop_of th
          |> Syntax.pretty_term (Config.put show_sorts true ctxt)
          |> Pretty.pure_string_of |> String.tokens Char.isSpace |> space_implode " "
      in space_implode "\t" [name, if null oracles then "-" else commas oracles, statement] end
    val output = cat_lines (map entry facts) ^ "\n"
  in
    Export.export_params (Context.Theory thy)
      {theory_name = Context.theory_long_name thy, binding = \<^path_binding>\<open>kuzelan/audit.tsv\<close>,
       executable = false, compress = false, strict = true} (XML.string output)
  end
\<close>

(* The additional witness still requires kernel_m and the initial layout.
   It does not discharge machine assumptions or information-flow premises. *)
ML_val \<open>
  val names = ["kernel_m.seL4_fastpath_refinement", "kernel_m.true_fp_refinement",
               "Syscall_AC.call_kernel_integrity", "Syscall_AC.call_kernel_pas_refined",
               "valid_initial_state_C.xnonleakage_C", "init_C_layout.Init_C_non_empty"]
  val _ = kuzelan_audit @{context} (map (fn n => (n, Proof_Context.get_thm @{context} n)) names)
\<close>

end
